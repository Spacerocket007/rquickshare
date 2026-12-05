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
use tokio::sync::{broadcast, mpsc};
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
        let mut events = adapter.discover_devices_with_changes().await?;
        info!("{INNER_NAME}: looking for phones over Bluetooth LE");

        // Reads happen one at a time, in their own task, so scanning goes on.
        let (read_tx, mut read_rx) = mpsc::channel::<Address>(32);
        let reader_adapter = adapter.clone();
        let sender = self.sender.clone();
        let reader_ctk = ctk.clone();
        let reader = tokio::spawn(async move {
            // address -> endpoint ID it advertised
            let mut known: HashMap<Address, String> = HashMap::new();
            loop {
                let addr = tokio::select! {
                    _ = reader_ctk.cancelled() => break,
                    a = read_rx.recv() => match a { Some(a) => a, None => break },
                };
                if known.contains_key(&addr) {
                    continue;
                }
                // Connected already: a transfer may be using it.
                if let Ok(d) = reader_adapter.device(addr) {
                    if d.is_connected().await.unwrap_or(false) {
                        continue;
                    }
                }
                match tokio::time::timeout(
                    Duration::from_secs(15),
                    read_advertisement(&reader_adapter, addr),
                )
                .await
                {
                    Ok(Ok(Some(found))) => {
                        info!(
                            "{INNER_NAME}: {} ({}) at {addr}",
                            found.name, found.endpoint_id
                        );
                        PEERS
                            .lock()
                            .unwrap()
                            .insert(found.endpoint_id.clone(), addr);
                        known.insert(addr, found.endpoint_id.clone());
                        let _ = sender.send(EndpointInfo {
                            fullname: format!("{BLE_ADDR_PREFIX}{}", found.endpoint_id),
                            id: format!("{BLE_ADDR_PREFIX}{}", found.endpoint_id),
                            name: Some(found.name),
                            // Packet builds the send address as "ip:port".
                            ip: Some("ble".into()),
                            port: Some(found.endpoint_id),
                            rtype: Some(found.device_type),
                            present: Some(true),
                        });
                    }
                    Ok(Ok(None)) => {
                        known.insert(addr, String::new());
                    }
                    Ok(Err(e)) => debug!("{INNER_NAME}: reading {addr}: {e}"),
                    Err(_) => debug!("{INNER_NAME}: reading {addr}: timed out"),
                }
                let _ = disconnect(&reader_adapter, addr).await;
            }
        });

        let mut last_try: HashMap<Address, Instant> = HashMap::new();
        loop {
            tokio::select! {
                _ = ctk.cancelled() => {
                    info!("{INNER_NAME}: tracker cancelled, breaking");
                    break;
                }
                ev = events.next() => {
                    let Some(ev) = ev else { break };
                    let AdapterEvent::DeviceAdded(addr) = ev else { continue };
                    let Ok(device) = adapter.device(addr) else { continue };
                    let has_nearby = device
                        .service_data()
                        .await
                        .ok()
                        .flatten()
                        .is_some_and(|d| d.contains_key(&NEARBY_SERVICE));
                    if !has_nearby {
                        continue;
                    }
                    let now = Instant::now();
                    if last_try.get(&addr).is_some_and(|t| now.duration_since(*t) < Duration::from_secs(30)) {
                        continue;
                    }
                    last_try.insert(addr, now);
                    let _ = read_tx.try_send(addr);
                }
            }
        }
        reader.abort();
        Ok(())
    }
}

struct FoundPhone {
    endpoint_id: String,
    name: String,
    device_type: DeviceType,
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
    if !device.is_connected().await? {
        let mut last = None;
        for _ in 0..3 {
            match device.connect().await {
                Ok(()) => {
                    last = None;
                    break;
                }
                Err(e) => {
                    last = Some(e);
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
        if let Some(e) = last {
            return Err(anyhow!("connecting: {e}"));
        }
    }
    for _ in 0..50 {
        if device.is_services_resolved().await? {
            return Ok(device);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(anyhow!("GATT services not resolved"))
}

async fn disconnect(adapter: &bluer::Adapter, addr: Address) -> Result<(), anyhow::Error> {
    let device = adapter.device(addr)?;
    if device.is_connected().await? {
        device.disconnect().await?;
    }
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
    let addr = PEERS
        .lock()
        .unwrap()
        .get(endpoint_id)
        .copied()
        .ok_or_else(|| anyhow!("{endpoint_id} hasn't been seen over Bluetooth LE"))?;
    info!("BleSocket: connecting to {endpoint_id} at {addr}");

    let session = bluer::Session::new().await?;
    let adapter = session.default_adapter().await?;
    let device = connect_le(&adapter, addr).await?;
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

    let (ours, theirs) = tokio::io::duplex(1 << 16);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    // Everything that touches the characteristics lives in this task: the
    // notification stream borrows `from`.
    tokio::spawn(async move {
        let result = async {
            let notifications = from.notify().await?;
            futures::pin_mut!(notifications);
            let weave = open_weave(to, &mut notifications).await?;
            let _ = ready_tx.send(Ok(()));
            pump(weave, &mut notifications, ours).await
        }
        .await;
        match result {
            Ok(()) => info!("BleSocket: closed"),
            Err(e) => info!("BleSocket: closed: {e}"),
        }
        let _ = device.disconnect().await;
    });
    ready_rx
        .await
        .map_err(|_| anyhow!("the Bluetooth LE connection failed"))?
        .map(|()| theirs)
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
            self.to.write(&packet).await?;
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

/// For logs: the base64 header a phone broadcasts under 0xFEF3.
#[allow(dead_code)]
fn decode_header(service_data: &[u8]) -> Option<Vec<u8>> {
    let s = std::str::from_utf8(service_data).ok()?;
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(s.trim_end_matches('='))
        .ok()
}
