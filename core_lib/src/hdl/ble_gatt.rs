//! Sending to a phone over Bluetooth LE, without a shared network.
//!
//! A phone that can receive (Quick Share visibility "Everyone", screen on)
//! broadcasts a short Nearby header under the 0xFEF3 service. Its full
//! advertisement, with the device name and Nearby endpoint ID, sits in a GATT
//! characteristic that anyone can read: `BleDiscovery` reads it and lists the
//! phone like an mDNS discovery would.
//!
//! `connect` then opens Nearby's "Weave" socket on the same GATT server: two
//! characteristics carrying small packets, reassembled into messages. Each
//! message starts with the 3-byte service ID hash of Quick Share (control
//! messages with 00 00 00). The Quick Share handshake runs over it, then the
//! transfer moves to our hotspot.
//!
//! Protocol details follow Google's open-source Nearby code
//! (internal/platform/implementation/apple/Mediums/BLE/Sockets and
//! connections/implementation/mediums/ble).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::anyhow;
use base64::Engine;
use bluer::gatt::remote::Characteristic;
use bluer::{AdapterEvent, Address, DiscoveryFilter, DiscoveryTransport};
use futures::StreamExt;
use once_cell::sync::Lazy;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::EndpointInfo;
use crate::utils::{DeviceType, parse_endpoint_info};

const INNER_NAME: &str = "BleDiscovery";

/// Nearby's BLE service.
const NEARBY_SERVICE: Uuid = Uuid::from_u128(0x0000fef3_0000_1000_8000_00805f9b34fb);
/// Advertisement slots: 00000000-0000-3000-8000-00000000000N.
const ADVERTISEMENT_SLOT_BASE: u128 = 0x00000000_0000_3000_8000_000000000000;
/// Weave socket: we write to this one...
const WEAVE_TO_PERIPHERAL: Uuid = Uuid::from_u128(0x00000100_0004_1000_8000_001a11000101);
/// ...and get notifications on this one.
const WEAVE_FROM_PERIPHERAL: Uuid = Uuid::from_u128(0x00000100_0004_1000_8000_001a11000102);

/// SHA-256("NearbySharing")[..3]: Quick Share's service ID hash.
const SERVICE_ID_HASH: [u8; 3] = [0xfc, 0x9f, 0x5e];
const CONTROL_PREFIX: [u8; 3] = [0, 0, 0];

/// Phones found over BLE: endpoint ID -> current Bluetooth address. The
/// address rotates every few minutes, the endpoint ID stays.
static PEERS: Lazy<Mutex<HashMap<String, Address>>> = Lazy::new(|| Mutex::new(HashMap::new()));

/// Devices already checked, kept across discovery restarts (Packet restarts
/// discovery on refresh): address -> the phone found there, or None for a
/// device that isn't a Quick Share phone.
static CHECKED: Lazy<Mutex<HashMap<Address, Option<FoundPhone>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));
/// Devices that couldn't be read: address -> when. Retried after a minute.
static FAILED: Lazy<Mutex<HashMap<Address, Instant>>> = Lazy::new(|| Mutex::new(HashMap::new()));

/// Addresses a Weave socket is using right now: discovery leaves them alone.
static IN_USE: Lazy<Mutex<std::collections::HashSet<Address>>> =
    Lazy::new(|| Mutex::new(std::collections::HashSet::new()));

/// Reads in a row that got no answer. A few of them, or no Bluetooth news at
/// all for a while, mean BlueZ is stuck (usually on a connection attempt left
/// over from before): discovery then cleans up and starts over.
/// A send is waiting for the phone's current address (its old one stopped
/// answering): discovery keeps reading devices even though a send is on.
static NEED_ADDRESS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// When the send now reaching a phone started, for the UI.
static CONNECT_STARTED: Lazy<Mutex<Option<Instant>>> = Lazy::new(|| Mutex::new(None));

/// Set when the user cancels a send that is still reaching the phone: the
/// attempt stops after its current try (stopping halfway would leave
/// Bluetooth stuck on a pending connection).
static ABORT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How long the send has been reaching the phone over Bluetooth, and whether
/// it is waiting to see the phone at a new address. None when no send is
/// reaching a phone.
pub fn connect_status() -> Option<(Duration, bool)> {
    let started = (*CONNECT_STARTED.lock().unwrap())?;
    Some((
        started.elapsed(),
        NEED_ADDRESS.load(std::sync::atomic::Ordering::SeqCst),
    ))
}

pub(crate) fn abort_connect() {
    ABORT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

static FAIL_STREAK: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// When each address was last heard advertising (while discovery runs).
/// Phones move to a new address often (every time Quick Share changes mode,
/// e.g. when a transfer ends): connecting to one they left gets no answer,
/// because Bluetooth waits for an advertisement from it first, for 8 s.
static LAST_SEEN: Lazy<Mutex<HashMap<Address, Instant>>> = Lazy::new(|| Mutex::new(HashMap::new()));

/// Discovery is running, so `LAST_SEEN` is current.
static DISCOVERING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Heard advertising this recently: still there.
const FRESH: Duration = Duration::from_secs(3);

fn seen_within(addr: &Address, within: Duration) -> bool {
    LAST_SEEN
        .lock()
        .unwrap()
        .get(addr)
        .is_some_and(|t| t.elapsed() < within)
}

/// The broadcast header seen last at each address (see `parse_header`).
static HEADERS: Lazy<Mutex<HashMap<Address, Header>>> = Lazy::new(|| Mutex::new(HashMap::new()));

/// Phones by the advertisement hash in their header: when a phone moves to a
/// new address and broadcasts the same advertisement, it's recognized
/// without connecting to it again.
static KNOWN_ADS: Lazy<Mutex<HashMap<[u8; 4], FoundPhone>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

/// Whether the header's service filter can be trusted to skip devices that
/// don't offer Quick Share: unknown until a phone was found whose header
/// lists it (trusted), never if one was found whose header didn't (broken).
static FILTER_TRUST: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
const FILTER_TRUSTED: u8 = 1;
const FILTER_BROKEN: u8 = 2;

/// How long a phone's connection from discovery is kept open, so tapping it
/// doesn't need a new connection (its address changes every few seconds).
const KEEP_CONNECTED: Duration = Duration::from_secs(45);

/// Too far away to send to anyway, and most likely not the user's phone.
const MIN_RSSI: i16 = -75;

/// The address part of a send request for a phone found over BLE.
pub const BLE_ADDR_PREFIX: &str = "ble:";

pub struct BleDiscovery {
    sender: broadcast::Sender<EndpointInfo>,
}

impl BleDiscovery {
    pub fn new(sender: broadcast::Sender<EndpointInfo>) -> Self {
        Self { sender }
    }

    pub async fn run(self, ctk: CancellationToken) -> Result<(), anyhow::Error> {
        let session = bluer::Session::new().await?;
        let adapter = session.default_adapter().await?;
        adapter.set_powered(true).await?;
        adapter
            .set_discovery_filter(DiscoveryFilter {
                transport: DiscoveryTransport::Le,
                duplicate_data: true,
                ..Default::default()
            })
            .await?;
        forget_stale(&adapter).await;
        FAIL_STREAK.store(0, std::sync::atomic::Ordering::SeqCst);
        let mut events = adapter.discover_devices_with_changes().await?;
        info!("{INNER_NAME}: looking for phones over Bluetooth LE");
        DISCOVERING.store(true, std::sync::atomic::Ordering::SeqCst);
        // Cleared however this returns.
        struct Discovering;
        impl Drop for Discovering {
            fn drop(&mut self) {
                DISCOVERING.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let _discovering = Discovering;

        // Reads happen one at a time, in their own task, so scanning goes on.
        // Candidates to read: address -> (header lists Quick Share, signal
        // strength). Likely Quick Share devices first, then the strongest
        // (most likely the user's own phone, next to the laptop).
        let candidates: std::sync::Arc<Mutex<HashMap<Address, (bool, i16)>>> = Default::default();
        let reader_candidates = candidates.clone();
        let reader_adapter = adapter.clone();
        let sender = self.sender.clone();
        let reader_ctk = ctk.clone();
        let reader = tokio::spawn(async move {
            let mut scanning_since = Instant::now()
                .checked_sub(Duration::from_secs(10))
                .unwrap_or_else(Instant::now);
            loop {
                // Finishes the attempt in progress before stopping: dropping
                // it halfway leaves Bluetooth stuck on a pending connection.
                if reader_ctk.is_cancelled() {
                    break;
                }
                // Leave the radio to the transfer, unless the send is waiting
                // for discovery to find the phone's new address.
                if super::sending() && !NEED_ADDRESS.load(std::sync::atomic::Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
                // Bluetooth stops scanning while it connects: after a read,
                // let it hear who is still there before choosing.
                if scanning_since.elapsed() < Duration::from_millis(1500) {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    continue;
                }
                let next = {
                    let mut c = reader_candidates.lock().unwrap();
                    // Not heard for a minute: gone. Not heard for a few
                    // seconds: most likely moved to another address (it
                    // stays listed in case it advertises here again).
                    c.retain(|a, _| seen_within(a, Duration::from_secs(60)));
                    let best = c
                        .iter()
                        .filter(|(a, _)| seen_within(a, FRESH))
                        .max_by_key(|(_, r)| **r)
                        .map(|(a, _)| *a);
                    if let Some(a) = best {
                        c.remove(&a);
                    }
                    best
                };
                let Some(addr) = next else {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    continue;
                };
                // Connected already: a transfer may be using it.
                if let Ok(d) = reader_adapter.device(addr) {
                    if d.is_connected().await.unwrap_or(false) {
                        continue;
                    }
                }
                let started = Instant::now();
                debug!("{INNER_NAME}: reading {addr}");
                let result = tokio::time::timeout(
                    Duration::from_secs(25),
                    read_advertisement(&reader_adapter, addr),
                )
                .await;
                match result {
                    Ok(Ok(found)) => {
                        FAIL_STREAK.store(0, std::sync::atomic::Ordering::SeqCst);
                        if let Some(f) = &found {
                            info!(
                                "{INNER_NAME}: {} ({}) at {addr}, read in {:.1}s",
                                f.name,
                                f.endpoint_id,
                                started.elapsed().as_secs_f32()
                            );
                            announce(&sender, addr, f);
                            learn_header(addr, f);
                        } else {
                            debug!("{INNER_NAME}: {addr} isn't a Quick Share device");
                        }
                        let is_phone = found.is_some();
                        CHECKED.lock().unwrap().insert(addr, found);
                        if is_phone {
                            // Keep the connection for a quick tap, then let go.
                            let adapter = reader_adapter.clone();
                            tokio::spawn(async move {
                                tokio::time::sleep(KEEP_CONNECTED).await;
                                if !IN_USE.lock().unwrap().contains(&addr) {
                                    let _ = disconnect(&adapter, addr).await;
                                }
                            });
                            continue;
                        }
                    }
                    Ok(Err(e)) => {
                        debug!("{INNER_NAME}: reading {addr}: {e}");
                        FAILED.lock().unwrap().insert(addr, Instant::now());
                        FAIL_STREAK.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    Err(_) => {
                        debug!("{INNER_NAME}: reading {addr}: timed out");
                        FAILED.lock().unwrap().insert(addr, Instant::now());
                        FAIL_STREAK.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
                // Also cancels a connection attempt still pending, and drops
                // the device so BlueZ holds nothing for it.
                let _ = disconnect(&reader_adapter, addr).await;
                let _ = forget(&reader_adapter, addr).await;
                scanning_since = Instant::now();
            }
        });

        // Phones found before a restart show up again right away.
        // Oldest first, so the newest address of each phone wins.
        let mut found: Vec<(Address, FoundPhone)> = CHECKED
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(a, f)| f.clone().map(|f| (*a, f)))
            .collect();
        found.sort_by_key(|(_, f)| f.found_at);
        for (addr, f) in &found {
            announce(&self.sender, *addr, f);
        }

        let mut last_try: HashMap<Address, Instant> = HashMap::new();
        // For the log: devices with a fixed address (a phone paired with this
        // computer shows up like that), at most every 30 s each.
        let mut last_fixed_log: HashMap<Address, Instant> = HashMap::new();
        let mut last_event = Instant::now();
        let mut check = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                _ = ctk.cancelled() => {
                    info!("{INNER_NAME}: tracker cancelled, breaking");
                    break;
                }
                _ = check.tick() => {
                    LAST_SEEN
                        .lock()
                        .unwrap()
                        .retain(|_, t| t.elapsed() < Duration::from_secs(120));
                    let streak = FAIL_STREAK.load(std::sync::atomic::Ordering::SeqCst);
                    let quiet = last_event.elapsed() > Duration::from_secs(20);
                    if (streak >= 3 || quiet) && !super::sending() {
                        warn!(
                            "{INNER_NAME}: Bluetooth looks stuck ({}); cleaning up and scanning again",
                            if quiet { "no devices seen for 20s".to_string() } else { format!("{streak} devices didn't answer") }
                        );
                        FAIL_STREAK.store(0, std::sync::atomic::Ordering::SeqCst);
                        FAILED.lock().unwrap().clear();
                        last_try.clear();
                        drop(events);
                        forget_stale(&adapter).await;
                        events = adapter.discover_devices_with_changes().await?;
                        last_event = Instant::now();
                    }
                }
                ev = events.next() => {
                    let Some(ev) = ev else { break };
                    last_event = Instant::now();
                    let AdapterEvent::DeviceAdded(addr) = ev else { continue };
                    LAST_SEEN.lock().unwrap().insert(addr, Instant::now());
                    let Ok(device) = adapter.device(addr) else { continue };
                    let service_data = device.service_data().await.ok().flatten();
                    let has_nearby = service_data
                        .as_ref()
                        .is_some_and(|d| d.contains_key(&NEARBY_SERVICE));
                    let header = service_data
                        .as_ref()
                        .and_then(|d| d.get(&NEARBY_SERVICE))
                        .and_then(|b| parse_header(b));
                    // A phone paired with this computer: BlueZ shows all its
                    // changing addresses as this one fixed address. Log what
                    // it advertises, to see whether we'd find it.
                    let le_random =
                        matches!(device.address_type().await, Ok(bluer::AddressType::LeRandom));
                    if !le_random
                        && last_fixed_log
                            .get(&addr)
                            .is_none_or(|t| t.elapsed() > Duration::from_secs(30))
                    {
                        last_fixed_log.insert(addr, Instant::now());
                        let keys: Vec<String> = service_data
                            .as_ref()
                            .map(|d| d.keys().map(|k| k.to_string()).collect())
                            .unwrap_or_default();
                        let checked = CHECKED.lock().unwrap().get(&addr).map(|e| e.is_some());
                        debug!(
                            "{INNER_NAME}: device with a fixed address {addr}: service data {keys:?}, paired {:?}, rssi {:?}, checked {checked:?}, header lists Quick Share {:?}, psm {:?}",
                            device.is_paired().await.ok(),
                            device.rssi().await.ok().flatten(),
                            header.as_ref().map(|h| h.quick_share),
                            header.as_ref().and_then(|h| h.psm),
                        );
                    }
                    if !has_nearby {
                        continue;
                    }
                    // Phones advertise Quick Share from rotating Bluetooth LE
                    // addresses. A device with a fixed address may also speak
                    // classic Bluetooth, and BlueZ would connect over that
                    // instead, which shows a pairing request on that phone
                    // (someone else's, usually). Leave those alone.
                    if !le_random {
                        continue;
                    }
                    let mut likely = true;
                    if let Some(h) = &header {
                        HEADERS.lock().unwrap().insert(addr, h.clone());
                        let new_addr = !CHECKED.lock().unwrap().contains_key(&addr);
                        let known = KNOWN_ADS.lock().unwrap().get(&h.hash).cloned();
                        if let (true, Some(mut phone)) = (new_addr, known) {
                            phone.found_at = Instant::now();
                            info!(
                                "{INNER_NAME}: {} ({}) at {addr}, recognized by its advertisement",
                                phone.name, phone.endpoint_id
                            );
                            CHECKED.lock().unwrap().insert(addr, Some(phone.clone()));
                            announce(&self.sender, addr, &phone);
                            continue;
                        }
                        if h.quick_share == Some(false) {
                            if FILTER_TRUST.load(std::sync::atomic::Ordering::SeqCst) == FILTER_TRUSTED {
                                continue;
                            }
                            likely = false;
                        }
                    }
                    {
                        let mut checked = CHECKED.lock().unwrap();
                        if let Some(entry) = checked.get_mut(&addr) {
                            // A phone still advertising at this address:
                            // it's current, a send should use it.
                            if let Some(phone) = entry.as_mut() {
                                phone.found_at = Instant::now();
                            }
                            continue;
                        }
                    }
                    let now = Instant::now();
                    if FAILED
                        .lock()
                        .unwrap()
                        .get(&addr)
                        .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(60))
                    {
                        continue;
                    }
                    if last_try.get(&addr).is_some_and(|t| now.duration_since(*t) < Duration::from_secs(30)) {
                        continue;
                    }
                    let rssi = device.rssi().await.ok().flatten();
                    if rssi.is_some_and(|r| r < MIN_RSSI) {
                        continue;
                    }
                    last_try.insert(addr, now);
                    candidates
                        .lock()
                        .unwrap()
                        .insert(addr, (likely, rssi.unwrap_or(MIN_RSSI)));
                }
            }
        }
        // The reader stops by itself after its current attempt.
        drop(reader);
        // Let go of the phones we kept connected for a quick tap (and any
        // read still in flight): BlueZ would otherwise keep them connected
        // after the app closes.
        let _ = tokio::time::timeout(Duration::from_secs(3), release_all(&adapter)).await;
        Ok(())
    }
}

fn announce(sender: &broadcast::Sender<EndpointInfo>, addr: Address, found: &FoundPhone) {
    PEERS
        .lock()
        .unwrap()
        .insert(found.endpoint_id.clone(), addr);
    let _ = sender.send(EndpointInfo {
        fullname: format!("{BLE_ADDR_PREFIX}{}", found.endpoint_id),
        id: format!("{BLE_ADDR_PREFIX}{}", found.endpoint_id),
        name: Some(found.name.clone()),
        // Packet builds the send address as "ip:port".
        ip: Some("ble".into()),
        port: Some(found.endpoint_id.clone()),
        rtype: Some(found.device_type.clone()),
        present: Some(true),
    });
}

#[derive(Clone)]
struct FoundPhone {
    endpoint_id: String,
    name: String,
    device_type: DeviceType,
    found_at: Instant,
}

async fn find_characteristic(
    device: &bluer::Device,
    wanted: impl Fn(Uuid) -> bool,
) -> Result<Vec<(Uuid, Characteristic)>, anyhow::Error> {
    let mut found = Vec::new();
    for service in device.services().await? {
        for c in service.characteristics().await? {
            let uuid = c.uuid().await?;
            if wanted(uuid) {
                found.push((uuid, c));
            }
        }
    }
    Ok(found)
}

async fn connect_le(
    adapter: &bluer::Adapter,
    addr: Address,
) -> Result<bluer::Device, anyhow::Error> {
    let device = adapter.device(addr)?;
    let started = Instant::now();
    if !device.is_connected().await? {
        // A phone answers within a second or two. Devices that don't (out of
        // range, or advertising without accepting connections) would block
        // the next ones: give up quickly.
        let connect = device.connect();
        tokio::pin!(connect);
        let result = tokio::time::timeout(Duration::from_secs(8), &mut connect).await;
        let failure = match result {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(anyhow!("connecting: {e}")),
            Err(_) => {
                // Cancel the attempt and let BlueZ finish it: Bluetooth
                // handles one pending connection at a time, so one left
                // behind blocks every later one.
                let _ = device.disconnect().await;
                let _ = tokio::time::timeout(Duration::from_secs(5), &mut connect).await;
                Some(anyhow!("no answer to the connection request"))
            }
        };
        if let Some(e) = failure {
            let _ = device.disconnect().await;
            return Err(e);
        }
    }
    for _ in 0..100 {
        if device.is_services_resolved().await? {
            debug!(
                "BleGatt: {addr} connected and ready in {:.1}s",
                started.elapsed().as_secs_f32()
            );
            return Ok(device);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(anyhow!("GATT services not resolved"))
}

/// Removes a device BlueZ remembers but that isn't paired, connected or in
/// use: that also cancels a connection attempt left pending (which would
/// otherwise block every other connection and pause scanning).
async fn forget(adapter: &bluer::Adapter, addr: Address) -> bool {
    if IN_USE.lock().unwrap().contains(&addr) {
        return false;
    }
    let Ok(device) = adapter.device(addr) else {
        return false;
    };
    if device.is_paired().await.unwrap_or(true) || device.is_connected().await.unwrap_or(true) {
        return false;
    }
    // Only the Bluetooth LE addresses phones rotate through: a classic
    // Bluetooth device may be a phone about to send us something (it
    // connects over classic Bluetooth), and forgetting it breaks that.
    if !matches!(device.address_type().await, Ok(bluer::AddressType::LeRandom)) {
        return false;
    }
    adapter.remove_device(addr).await.is_ok()
}

/// Clean slate: forget every unpaired, unconnected device, including ones a
/// previous run (or another app) left half-connected.
async fn forget_stale(adapter: &bluer::Adapter) {
    let Ok(addrs) = adapter.device_addresses().await else {
        return;
    };
    let mut n = 0;
    for addr in addrs {
        // A phone seen lately stays: a send may be about to use it, and
        // forgetting it makes BlueZ answer "not present" until it shows
        // up again.
        let known_phone = CHECKED
            .lock()
            .unwrap()
            .get(&addr)
            .is_some_and(|f| f.as_ref().is_some_and(|f| f.found_at.elapsed() < Duration::from_secs(90)));
        if known_phone {
            continue;
        }
        if forget(adapter, addr).await {
            n += 1;
        }
    }
    if n > 0 {
        debug!("{INNER_NAME}: forgot {n} stale Bluetooth devices");
    }
}

/// Disconnects every unpaired device that's connected and not carrying a
/// transfer: the ones discovery connected to.
async fn release_all(adapter: &bluer::Adapter) {
    // A send is reaching the phone over the connection discovery opened.
    if super::sending() {
        return;
    }
    let Ok(addrs) = adapter.device_addresses().await else {
        return;
    };
    let mut n = 0;
    for addr in addrs {
        if IN_USE.lock().unwrap().contains(&addr) {
            continue;
        }
        let Ok(device) = adapter.device(addr) else {
            continue;
        };
        if device.is_paired().await.unwrap_or(true) || !device.is_connected().await.unwrap_or(false) {
            continue;
        }
        if device.disconnect().await.is_ok() {
            n += 1;
        }
    }
    if n > 0 {
        info!("{INNER_NAME}: disconnected {n} phone(s) on the way out");
    }
}

async fn disconnect(adapter: &bluer::Adapter, addr: Address) -> Result<(), anyhow::Error> {
    // Also cancels a connection attempt that is still pending.
    adapter.device(addr)?.disconnect().await?;
    Ok(())
}

/// Reads the advertisement slots of a Nearby GATT server. None if it isn't a
/// Quick Share device.
async fn read_advertisement(
    adapter: &bluer::Adapter,
    addr: Address,
) -> Result<Option<FoundPhone>, anyhow::Error> {
    let device = connect_le(adapter, addr).await?;
    let slots = find_characteristic(&device, |u| {
        (u.as_u128() & !0xff) == ADVERTISEMENT_SLOT_BASE
    })
    .await?;
    for (_, c) in slots {
        let Ok(value) = c.read().await else { continue };
        if let Some(found) = parse_gatt_advertisement(&value) {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

/// A Nearby BLE advertisement: 1 byte version/socket version/fast flag,
/// 3 bytes service ID hash, 4 bytes data length, data. The data is a
/// Connections advertisement: 1 byte version/PCP, 3 bytes service ID hash,
/// 4 bytes endpoint ID, 1 byte endpoint info length, endpoint info, ...
fn parse_gatt_advertisement(b: &[u8]) -> Option<FoundPhone> {
    if b.len() < 8 || b[1..4] != SERVICE_ID_HASH {
        return None;
    }
    let len = u32::from_be_bytes(b[4..8].try_into().ok()?) as usize;
    let data = b.get(8..8 + len)?;
    if data.len() < 9 || data[1..4] != SERVICE_ID_HASH {
        return None;
    }
    let endpoint_id = String::from_utf8(data[4..8].to_vec()).ok()?;
    let info_len = data[8] as usize;
    let info = data.get(9..9 + info_len)?;
    let (device_type, name) = parse_endpoint_info(info).ok()?;
    Some(FoundPhone {
        found_at: Instant::now(),
        endpoint_id,
        name,
        device_type,
    })
}

/// Weave packet header bits.
const CONTROL: u8 = 0x80;
const FIRST: u8 = 0x08;
const LAST: u8 = 0x04;
const CMD_CONNECTION_REQUEST: u8 = 0;
const CMD_CONNECTION_CONFIRM: u8 = 1;
const CMD_ERROR: u8 = 2;

/// Opens a Weave socket to a phone found by `BleDiscovery`. `endpoint_id` is
/// what follows "ble:" in the send address. Returns a byte stream: what is
/// written to it reaches the phone's Nearby stack, what the phone sends comes
/// out of it.
pub async fn connect(endpoint_id: &str) -> Result<DuplexStream, anyhow::Error> {
    let session = bluer::Session::new().await?;
    let adapter = session.default_adapter().await?;
    // The phone's address changes every few seconds. Try the newest one
    // (usually still connected from discovery); when it fails, wait for
    // discovery to see the phone at a new address.
    let started = Instant::now();
    let mut tries: HashMap<Address, u32> = HashMap::new();
    // An address that just failed waits a moment before the next try: the
    // phone is often only busy, or BlueZ needs to see it again.
    let mut wait_until: HashMap<Address, Instant> = HashMap::new();
    let mut last_err = anyhow!("{endpoint_id} hasn't been seen over Bluetooth LE");
    // Cleared however this returns.
    struct Waiting;
    impl Drop for Waiting {
        fn drop(&mut self) {
            NEED_ADDRESS.store(false, std::sync::atomic::Ordering::SeqCst);
            *CONNECT_STARTED.lock().unwrap() = None;
        }
    }
    let _waiting = Waiting;
    let generation = ABORT.load(std::sync::atomic::Ordering::SeqCst);
    *CONNECT_STARTED.lock().unwrap() = Some(started);
    while started.elapsed() < Duration::from_secs(45) {
        if ABORT.load(std::sync::atomic::Ordering::SeqCst) != generation {
            return Err(anyhow!("canceled"));
        }
        // Only addresses Bluetooth still knows: one that's gone (the phone
        // moved to a new address) fails right away, so don't waste a try.
        let present: std::collections::HashSet<Address> = adapter
            .device_addresses()
            .await
            .unwrap_or_default()
            .into_iter()
            .collect();
        // This phone's addresses Bluetooth still knows, newest first.
        let mine: Vec<(Address, Instant)> = CHECKED
            .lock()
            .unwrap()
            .iter()
            .filter(|(a, _)| present.contains(a))
            .filter_map(|(a, f)| {
                f.as_ref()
                    .filter(|f| f.endpoint_id == endpoint_id)
                    .filter(|f| f.found_at.elapsed() < Duration::from_secs(90))
                    .map(|f| (*a, f.found_at))
            })
            .collect();
        let discovering = DISCOVERING.load(std::sync::atomic::Ordering::SeqCst);
        let mut usable = Vec::new();
        for (a, t) in mine {
            // While discovery runs it hears the phone's current address: one
            // it hasn't heard for a few seconds was left (connecting would
            // wait 8 s for nothing). Still connected from discovery counts
            // (a connected phone may stop advertising that address).
            // (Not held across the await below.)
            let in_use = IN_USE.lock().unwrap().contains(&a);
            let current = !discovering
                || seen_within(&a, Duration::from_secs(5))
                || in_use
                || match adapter.device(a) {
                    Ok(d) => d.is_connected().await.unwrap_or(false),
                    Err(_) => false,
                };
            if current {
                usable.push((a, t));
            }
        }
        let next = usable
            .into_iter()
            // A fresh address gets a few tries: the first can hit
            // discovery's connection just as it closes. An older one most
            // likely changed already: one try, then look for the new one.
            .filter(|(a, t)| {
                let limit = if t.elapsed() < KEEP_CONNECTED { 3 } else { 1 };
                tries.get(a).copied().unwrap_or(0) < limit
                    && wait_until.get(a).is_none_or(|w| Instant::now() >= *w)
            })
            .max_by_key(|(_, t)| *t)
            .map(|(a, _)| a);
        let Some(addr) = next else {
            // No address left to try: let discovery look for the phone.
            NEED_ADDRESS.store(true, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(300)).await;
            continue;
        };
        NEED_ADDRESS.store(false, std::sync::atomic::Ordering::SeqCst);
        let n = tries.entry(addr).or_insert(0);
        *n += 1;
        info!("BleSocket: connecting to {endpoint_id} at {addr} (try {n})");
        match open_socket(&adapter, addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => {
                info!("BleSocket: {addr}: {e}");
                wait_until.insert(addr, Instant::now() + Duration::from_secs(3));
                let _ = disconnect(&adapter, addr).await;
                last_err = e;
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
    }
    Err(last_err)
}

async fn open_socket(
    adapter: &bluer::Adapter,
    addr: Address,
) -> Result<DuplexStream, anyhow::Error> {
    let device = connect_le(adapter, addr).await?;
    let chars = find_characteristic(&device, |u| {
        u == WEAVE_TO_PERIPHERAL || u == WEAVE_FROM_PERIPHERAL
    })
    .await?;
    let to = chars
        .iter()
        .find(|(u, _)| *u == WEAVE_TO_PERIPHERAL)
        .map(|(_, c)| c.clone())
        .ok_or_else(|| anyhow!("the phone has no Weave write characteristic"))?;
    let from = chars
        .iter()
        .find(|(u, _)| *u == WEAVE_FROM_PERIPHERAL)
        .map(|(_, c)| c.clone())
        .ok_or_else(|| anyhow!("the phone has no Weave notify characteristic"))?;

    IN_USE.lock().unwrap().insert(addr);
    let (ours, theirs) = tokio::io::duplex(1 << 16);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<Result<(), anyhow::Error>>();
    // Everything that touches the characteristics lives in this task: the
    // notification stream borrows `from`.
    tokio::spawn(async move {
        let mut ready_tx = Some(ready_tx);
        let result: Result<(), anyhow::Error> = async {
            let notifications = from.notify().await?;
            futures::pin_mut!(notifications);
            let weave = open_weave(to, &mut notifications).await?;
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Ok(()));
            }
            pump(weave, &mut notifications, ours).await
        }
        .await;
        match result {
            Ok(()) => info!("BleSocket: closed"),
            Err(e) => {
                info!("BleSocket: closed: {e}");
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Err(e));
                }
            }
        }
        IN_USE.lock().unwrap().remove(&addr);
        let _ = device.disconnect().await;
    });
    ready_rx
        .await
        .map_err(|_| anyhow!("the Bluetooth LE connection failed"))??;
    Ok(theirs)
}

/// Weave handshake and the Nearby introduction message.
async fn open_weave<S: futures::Stream<Item = Vec<u8>> + Unpin>(
    to: Characteristic,
    notifications: &mut S,
) -> Result<Weave, anyhow::Error> {
    // Connection request: version 1 only, packet size 0 = "you choose".
    to.write(&[CONTROL | CMD_CONNECTION_REQUEST, 0, 1, 0, 1, 0, 0])
        .await?;
    let confirm = tokio::time::timeout(Duration::from_secs(10), notifications.next())
        .await
        .map_err(|_| anyhow!("no Weave connection confirm"))?
        .ok_or_else(|| anyhow!("notifications ended"))?;
    if confirm.len() < 5 || confirm[0] & CONTROL == 0 || confirm[0] & 0x0f != CMD_CONNECTION_CONFIRM
    {
        return Err(anyhow!("unexpected Weave reply {}", hex::encode(&confirm)));
    }
    let packet_size = (u16::from_be_bytes([confirm[3], confirm[4]]) as usize).max(20);
    info!("BleSocket: connected, packets of {packet_size} bytes");

    let mut weave = Weave {
        to,
        packet_size,
        // The connection request and confirm used counter 0.
        send_counter: 1,
        recv_counter: 1,
    };

    // Introduction: control prefix + SocketControlFrame{type: INTRODUCTION,
    // introduction: {service_id_hash, socket_version: V2}}.
    let mut intro = CONTROL_PREFIX.to_vec();
    intro.extend_from_slice(&[0x08, 0x01, 0x12, 0x07, 0x0a, 0x03]);
    intro.extend_from_slice(&SERVICE_ID_HASH);
    intro.extend_from_slice(&[0x10, 0x02]);
    weave.send_message(&intro).await?;
    Ok(weave)
}

struct Weave {
    to: Characteristic,
    packet_size: usize,
    send_counter: u8,
    recv_counter: u8,
}

impl Weave {
    async fn send_message(&mut self, msg: &[u8]) -> Result<(), anyhow::Error> {
        let chunk = self.packet_size - 1;
        let mut offset = 0;
        loop {
            let end = (offset + chunk).min(msg.len());
            let mut header = self.send_counter << 4;
            if offset == 0 {
                header |= FIRST;
            }
            if end == msg.len() {
                header |= LAST;
            }
            let mut packet = Vec::with_capacity(1 + end - offset);
            packet.push(header);
            packet.extend_from_slice(&msg[offset..end]);
            // With a response: the phone has the packet when this returns,
            // so progress is real and nothing is lost when the link closes.
            self.to
                .write_ext(
                    &packet,
                    &bluer::gatt::remote::CharacteristicWriteRequest {
                        op_type: bluer::gatt::WriteOp::Request,
                        ..Default::default()
                    },
                )
                .await?;
            self.send_counter = (self.send_counter + 1) % 8;
            offset = end;
            if offset >= msg.len() {
                return Ok(());
            }
        }
    }
}

/// Moves bytes between the stream given to Quick Share and the Weave socket.
async fn pump<S: futures::Stream<Item = Vec<u8>> + Unpin>(
    mut weave: Weave,
    notifications: &mut S,
    mut ours: DuplexStream,
) -> Result<(), anyhow::Error> {
    let mut out = vec![0u8; 4096];
    let mut incoming: Option<Vec<u8>> = None;
    loop {
        tokio::select! {
            n = ours.read(&mut out) => {
                let n = n?;
                if n == 0 {
                    return Ok(());
                }
                let mut msg = SERVICE_ID_HASH.to_vec();
                msg.extend_from_slice(&out[..n]);
                weave.send_message(&msg).await?;
            }
            p = notifications.next() => {
                let p = p.ok_or_else(|| anyhow!("the phone disconnected"))?;
                if p.is_empty() {
                    continue;
                }
                let header = p[0];
                if header & CONTROL != 0 {
                    if header & 0x0f == CMD_ERROR {
                        return Err(anyhow!("the phone sent a Weave error"));
                    }
                    continue;
                }
                let counter = (header >> 4) & 0x07;
                if counter != weave.recv_counter {
                    return Err(anyhow!(
                        "Weave packet {counter} out of order (expected {})",
                        weave.recv_counter
                    ));
                }
                weave.recv_counter = (weave.recv_counter + 1) % 8;
                if header & FIRST != 0 {
                    incoming = Some(Vec::new());
                }
                let Some(buf) = incoming.as_mut() else { continue };
                buf.extend_from_slice(&p[1..]);
                if header & LAST != 0 {
                    let msg = incoming.take().unwrap_or_default();
                    if msg.len() < 3 || msg[..3] == CONTROL_PREFIX {
                        trace!("BleSocket: control message {}", hex::encode(&msg));
                        continue;
                    }
                    if msg[..3] != SERVICE_ID_HASH {
                        continue;
                    }
                    ours.write_all(&msg[3..]).await?;
                }
            }
        }
    }
}

/// The short header a phone broadcasts under 0xFEF3 (Nearby's BLE v2,
/// connections/implementation/mediums/ble/ble_advertisement_header.cc):
/// 1 byte version (3 bits, 2), extended flag, slot count; 10 bytes bloom
/// filter of the service IDs it offers; 4 bytes hash of its advertisement;
/// optionally 2 bytes L2CAP PSM. Sent raw or as web-safe base64.
#[derive(Clone)]
struct Header {
    /// Whether the bloom filter may contain Quick Share. None for an empty
    /// filter, which says nothing.
    quick_share: Option<bool>,
    hash: [u8; 4],
    psm: Option<u16>,
}

fn parse_header(data: &[u8]) -> Option<Header> {
    let valid = |b: &[u8]| (b.len() == 15 || b.len() == 17) && b[0] >> 5 == 2;
    let mut bytes = None;
    if let Ok(text) = std::str::from_utf8(data) {
        let text = text.trim_end_matches('=');
        bytes = [
            base64::engine::general_purpose::URL_SAFE_NO_PAD,
            base64::engine::general_purpose::STANDARD_NO_PAD,
        ]
        .iter()
        .filter_map(|e| e.decode(text).ok())
        .find(|b| valid(b.as_slice()));
    }
    let b = match bytes {
        Some(b) => b,
        None if valid(data) => data.to_vec(),
        None => return None,
    };
    let bloom = &b[1..11];
    Some(Header {
        quick_share: bloom
            .iter()
            .any(|x| *x != 0)
            .then(|| bloom_may_contain(bloom, "NearbySharing")),
        hash: b[11..15].try_into().ok()?,
        psm: (b.len() == 17).then(|| u16::from_be_bytes([b[15], b[16]])),
    })
}

/// Nearby's BloomFilter::PossiblyContains (mediums/ble/bloom_filter.cc): 5
/// positions from the low 64 bits of MurmurHash3_x64_128(s, seed 0), as
/// hash1 + i * hash2 (i = 1..5) on 32 bits, negatives bit-flipped; bit n is
/// bit n % 8 of byte n / 8.
fn bloom_may_contain(bloom: &[u8], s: &str) -> bool {
    let (h, _) = murmur3_x64_128(s.as_bytes(), 0);
    let (hash1, hash2) = (h as u32, (h >> 32) as u32);
    let bits = bloom.len() * 8;
    (1..=5u32).all(|i| {
        let mut c = hash1.wrapping_add(i.wrapping_mul(hash2)) as i32;
        if c < 0 {
            c = !c;
        }
        let n = c as usize % bits;
        bloom[n / 8] >> (n % 8) & 1 == 1
    })
}

fn murmur3_x64_128(data: &[u8], seed: u32) -> (u64, u64) {
    const C1: u64 = 0x87c37b91114253d5;
    const C2: u64 = 0x4cf5ad432745937f;
    fn fmix(mut k: u64) -> u64 {
        k ^= k >> 33;
        k = k.wrapping_mul(0xff51afd7ed558ccd);
        k ^= k >> 33;
        k = k.wrapping_mul(0xc4ceb9fe1a85ec53);
        k ^ (k >> 33)
    }
    let (mut h1, mut h2) = (seed as u64, seed as u64);
    let mut chunks = data.chunks_exact(16);
    for b in &mut chunks {
        let k1 = u64::from_le_bytes(b[..8].try_into().unwrap());
        let k2 = u64::from_le_bytes(b[8..].try_into().unwrap());
        h1 ^= k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
        h1 = h1.rotate_left(27).wrapping_add(h2).wrapping_mul(5).wrapping_add(0x52dce729);
        h2 ^= k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
        h2 = h2.rotate_left(31).wrapping_add(h1).wrapping_mul(5).wrapping_add(0x38495ab5);
    }
    let tail = chunks.remainder();
    let (mut k1, mut k2) = (0u64, 0u64);
    for (i, &b) in tail.iter().enumerate() {
        if i < 8 {
            k1 ^= (b as u64) << (8 * i);
        } else {
            k2 ^= (b as u64) << (8 * (i - 8));
        }
    }
    if tail.len() > 8 {
        h2 ^= k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
    }
    if !tail.is_empty() {
        h1 ^= k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
    }
    h1 ^= data.len() as u64;
    h2 ^= data.len() as u64;
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    h1 = fmix(h1);
    h2 = fmix(h2);
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    (h1, h2)
}

/// A phone was read at `addr`: remember its advertisement hash, and check
/// the header's service filter against what was read.
fn learn_header(addr: Address, phone: &FoundPhone) {
    let Some(h) = HEADERS.lock().unwrap().get(&addr).cloned() else {
        return;
    };
    let mut known = KNOWN_ADS.lock().unwrap();
    known.retain(|_, p| p.found_at.elapsed() < Duration::from_secs(30 * 60));
    known.insert(h.hash, phone.clone());
    drop(known);
    debug!(
        "{INNER_NAME}: {addr} header: lists Quick Share {:?}, advertisement {}, psm {:?}",
        h.quick_share,
        hex::encode(h.hash),
        h.psm
    );
    match h.quick_share {
        Some(true) => {
            let _ = FILTER_TRUST.compare_exchange(
                0,
                FILTER_TRUSTED,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            );
        }
        Some(false) => {
            if FILTER_TRUST.swap(FILTER_BROKEN, std::sync::atomic::Ordering::SeqCst) != FILTER_BROKEN {
                warn!("{INNER_NAME}: {addr} offers Quick Share but its header doesn't list it: reading every device from now on");
            }
        }
        None => {}
    }
}

#[cfg(test)]
mod header_tests {
    use super::*;

    #[test]
    fn murmur3_known_values() {
        // mmh3.hash64("foo") and mmh3.hash128("hello") / ("foo", 42).
        let (a, b) = murmur3_x64_128(b"foo", 0);
        assert_eq!((a as i64, b as i64), (-2129773440516405919, 9128664383759220103));
        let (a, b) = murmur3_x64_128(b"hello", 0);
        assert_eq!(((b as u128) << 64) | a as u128, 121118445609844952839898260755277781762);
        let (a, b) = murmur3_x64_128(b"foo", 42);
        assert_eq!(((b as u128) << 64) | a as u128, 215966891540331383248189432718888555506);
    }

    #[test]
    fn header_round_trip() {
        // Build a header like a phone does: Quick Share plus a random ID.
        let mut bloom = [0u8; 10];
        for s in ["NearbySharing", "x7Qz"] {
            let (h, _) = murmur3_x64_128(s.as_bytes(), 0);
            let (h1, h2) = (h as u32, (h >> 32) as u32);
            for i in 1..=5u32 {
                let mut c = h1.wrapping_add(i.wrapping_mul(h2)) as i32;
                if c < 0 {
                    c = !c;
                }
                let n = c as usize % 80;
                bloom[n / 8] |= 1 << (n % 8);
            }
        }
        let mut raw = vec![0x41];
        raw.extend_from_slice(&bloom);
        raw.extend_from_slice(&[1, 2, 3, 4, 0x00, 0x81]);
        let h = parse_header(&raw).unwrap();
        assert_eq!(h.quick_share, Some(true));
        assert_eq!(h.hash, [1, 2, 3, 4]);
        assert_eq!(h.psm, Some(0x81));
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw);
        assert_eq!(parse_header(b64.as_bytes()).unwrap().quick_share, Some(true));
        let mut other = vec![0x41];
        other.extend_from_slice(&[0x01; 10]);
        other.extend_from_slice(&[0; 4]);
        assert_ne!(parse_header(&other).unwrap().quick_share, None);
    }
}
