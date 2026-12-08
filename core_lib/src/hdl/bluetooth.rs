//! Experimental: accept Quick Share connections over Bluetooth Classic (RFCOMM).
//!
//! Turned on with RQS_BLUETOOTH=1. This is the first half of Quick Share
//! without a shared Wi-Fi network: the phone finds the laptop and connects over
//! Bluetooth, and can then offer to switch to Wi-Fi Direct.
//!
//! The phone finds the laptop through a BLE advertisement (service data under
//! 0xFEF3) that carries the laptop's Bluetooth MAC address, then connects over
//! Bluetooth Classic RFCOMM. Like Android, it also gives the adapter a
//! Nearby-formatted name and makes it discoverable, for phones that search by
//! name. Both are restored when the service stops.

use anyhow::anyhow;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bluer::adv::{Advertisement, SecondaryChannel, Type as AdvType};
use bluer::agent::{Agent, ReqError};
use bluer::rfcomm::{Profile, Role};
use futures::StreamExt;
use tokio::sync::broadcast::Sender;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::DEVICE_NAME;
use crate::channel::{self, ChannelMessage, MessageClient, TransferKind};
use crate::errors::AppError;
use crate::hdl::{InboundRequest, TransferState};
use crate::utils::{DeviceType, gen_mdns_endpoint_info};

const INNER_NAME: &str = "BluetoothServer";

/// UUID.nameUUIDFromBytes("NearbySharing"): the RFCOMM service Quick Share connects to.
const SERVICE_UUID: Uuid = Uuid::from_u128(0xa82efa21_ae5c_3dde_9bbc_f16da7b16c5a);

/// 0000fef3-0000-1000-8000-00805f9b34fb: the BLE service data UUID Nearby
/// Connections scans for (kCopresenceServiceUuid).
const COPRESENCE_UUID: Uuid = Uuid::from_u128(0x0000fef3_0000_1000_8000_00805f9b34fb);

/// RFCOMM channel we listen on. Without an explicit channel BlueZ publishes
/// an SDP record with no RFCOMM entry, and the phone hangs up after the
/// lookup. Any free channel works: the phone reads it from SDP.
const RFCOMM_CHANNEL: u16 = 23;

/// Phones our agent let pair Just Works for a transfer. Forgotten again once
/// the transfer is over (see `forget_temporary_pairing`).
static TEMP_PAIRED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<bluer::Address>>> =
    std::sync::LazyLock::new(Default::default);

/// Phones whose code pairing our agent accepted, waiting for their Quick
/// Share connection (see the agent's `request_confirmation`).
static CODE_PAIRED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<bluer::Address>>> =
    std::sync::LazyLock::new(Default::default);

/// A phone nearby is sharing right now (its Quick Share advertisement was
/// seen lately) and we're visible.
static SHARING_NEARBY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// How long a phone whose code pairing we accepted has to connect to Quick
/// Share before the pairing is undone.
const CODE_PAIRING_WAIT: std::time::Duration = std::time::Duration::from_secs(45);

/// First 3 bytes of SHA-256("NearbySharing"), as in the mDNS service name.
const SERVICE_ID_HASH: [u8; 3] = [0xFC, 0x9F, 0x5E];

/// Longest endpoint info Nearby Connections accepts in a Bluetooth name.
const MAX_ENDPOINT_INFO_LENGTH: usize = 131;

/// Builds the Bluetooth device name in the Nearby Connections layout
/// (google/nearby, connections/implementation/bluetooth_device_name.cc):
/// version+PCP, endpoint id, service id hash, WebRTC state, 6 reserved bytes,
/// endpoint info length, endpoint info. Encoded as URL-safe base64, no padding.
pub fn gen_bluetooth_name(endpoint_id: [u8; 4], endpoint_info: &[u8]) -> String {
    let info = &endpoint_info[..endpoint_info.len().min(MAX_ENDPOINT_INFO_LENGTH)];

    let mut name = Vec::with_capacity(16 + info.len());
    name.push(0x23); // version 1 (upper 3 bits), P2P_POINT_TO_POINT (lower 5 bits)
    name.extend_from_slice(&endpoint_id);
    name.extend_from_slice(&SERVICE_ID_HASH);
    name.push(0x00); // WebRTC: not connectable
    name.extend_from_slice(&[0u8; 6]); // reserved
    name.push(info.len() as u8);
    name.extend_from_slice(info);

    URL_SAFE_NO_PAD.encode(&name)
}

/// Builds the BLE service data for a regular (not "fast") Nearby advertisement.
///
/// Inner part, connections/implementation/ble_advertisement.cc:
/// version+PCP, service id hash, endpoint id, endpoint info length, endpoint
/// info, Bluetooth MAC, UWB address length (0), extra field (WebRTC: no).
///
/// Outer part, connections/implementation/mediums/ble/ble_advertisement.cc:
/// version 2 + socket version 2 (not fast), service id hash, inner length as a
/// big-endian u32, inner part, 2-byte device token.
pub fn gen_ble_advertisement(
    endpoint_id: [u8; 4],
    endpoint_info: &[u8],
    bt_mac: [u8; 6],
    device_token: [u8; 2],
) -> Vec<u8> {
    let info = &endpoint_info[..endpoint_info.len().min(MAX_ENDPOINT_INFO_LENGTH)];

    let mut inner = Vec::with_capacity(17 + info.len());
    inner.push(0x23); // version 1, P2P_POINT_TO_POINT
    inner.extend_from_slice(&SERVICE_ID_HASH);
    inner.extend_from_slice(&endpoint_id);
    inner.push(info.len() as u8);
    inner.extend_from_slice(info);
    inner.extend_from_slice(&bt_mac);
    inner.push(0x00); // UWB address length
    inner.push(0x00); // extra field: WebRTC not connectable

    let mut outer = Vec::with_capacity(10 + inner.len());
    outer.push((2 << 5) | (2 << 2)); // version 2, socket version 2, not fast
    outer.extend_from_slice(&SERVICE_ID_HASH);
    outer.extend_from_slice(&(inner.len() as u32).to_be_bytes());
    outer.extend_from_slice(&inner);
    outer.extend_from_slice(&device_token);
    outer
}

pub struct BluetoothServer {
    endpoint_id: [u8; 4],
    sender: Sender<ChannelMessage>,
    // "A phone nearby is sharing" events from the BLE listener.
    nearby: tokio::sync::Mutex<tokio::sync::broadcast::Receiver<()>>,
    // Hidden from others: no advertising, no coded name, no connections.
    visibility: tokio::sync::watch::Receiver<crate::Visibility>,
}

impl BluetoothServer {
    pub fn new(
        endpoint_id: [u8; 4],
        sender: Sender<ChannelMessage>,
        nearby: tokio::sync::broadcast::Receiver<()>,
        visibility: tokio::sync::watch::Receiver<crate::Visibility>,
    ) -> Self {
        Self {
            endpoint_id,
            sender,
            nearby: tokio::sync::Mutex::new(nearby),
            visibility,
        }
    }

    pub async fn run(&self, ctk: CancellationToken) -> Result<(), anyhow::Error> {
        let session = bluer::Session::new().await?;
        let adapter = session.default_adapter().await?;
        adapter.set_powered(true).await?;

        // Remember the adapter's settings, to put them back when we stop. A
        // run that was killed before it could do that left them in a file:
        // those are the real ones.
        let (old_alias, old_discoverable, old_timeout) = match saved_adapter_state() {
            Some(saved) => {
                info!("{INNER_NAME}: restoring Bluetooth name {:?} from a previous run", saved.0);
                saved
            }
            None => (
                adapter.alias().await?,
                adapter.is_discoverable().await?,
                adapter.discoverable_timeout().await?,
            ),
        };
        save_adapter_state(&old_alias, old_discoverable, old_timeout);

        let device_name = DEVICE_NAME.read().unwrap().clone();
        let endpoint_info =
            URL_SAFE_NO_PAD.decode(gen_mdns_endpoint_info(DeviceType::Laptop as u8, &device_name))?;
        let bt_name = gen_bluetooth_name(self.endpoint_id, &endpoint_info);

        let profile = Profile {
            uuid: SERVICE_UUID,
            name: Some("NearbySharing".to_string()),
            role: Some(Role::Server),
            channel: Some(RFCOMM_CHANNEL),
            // Android connects with an insecure RFCOMM socket: no pairing.
            require_authentication: Some(false),
            require_authorization: Some(false),
            ..Default::default()
        };
        let requests = session.register_profile(profile).await?;

        // Android connects with an "insecure" RFCOMM socket: the link is
        // encrypted through Just Works pairing without bonding. BlueZ asks the
        // desktop's agent to authorize that, which nobody answers, so the phone
        // gives up. While we run, act as the default agent: allow Just Works
        // pairing and allow only our own service. Dropping the handle hands
        // pairing back to the desktop's agent.
        let mut agent = Agent::default();
        agent.request_default = true;
        agent.request_authorization = Some(Box::new(|req| {
            Box::pin(async move {
                info!("{INNER_NAME}: allowing Just Works pairing (no bonding) from {}", req.device);
                TEMP_PAIRED.lock().unwrap().insert(req.device);
                Ok(())
            })
        }));
        agent.authorize_service = Some(Box::new(|req| {
            Box::pin(async move {
                if req.service == SERVICE_UUID {
                    info!("{INNER_NAME}: allowing {} to use Quick Share", req.device);
                    Ok(())
                } else {
                    warn!("{INNER_NAME}: refusing {} access to service {}", req.device, req.service);
                    Err(ReqError::Rejected)
                }
            })
        }));
        // A code pairing (numeric comparison) comes from a phone that still
        // has this computer in its paired devices while the computer doesn't
        // (paired once, then removed here only). Refused, the transfer fails.
        // So while a phone nearby is sharing, accept it over classic
        // Bluetooth (the phone shows the code and its owner confirms there),
        // and keep it only if that phone then connects to Quick Share: both
        // sides are paired again, as the phone expects. Anything else (Bluetooth
        // LE, nobody sharing) is refused.
        let agent_adapter = adapter.clone();
        agent.request_confirmation = Some(Box::new(move |req| {
            let adapter = agent_adapter.clone();
            Box::pin(async move {
                let classic = match adapter.device(req.device) {
                    Ok(d) => !matches!(d.address_type().await, Ok(bluer::AddressType::LeRandom)),
                    Err(_) => false,
                };
                if !classic || !SHARING_NEARBY.load(std::sync::atomic::Ordering::SeqCst) {
                    warn!(
                        "{INNER_NAME}: refusing code pairing (confirm {:06}) from {}",
                        req.passkey, req.device
                    );
                    return Err(ReqError::Rejected);
                }
                info!(
                    "{INNER_NAME}: accepting code pairing (confirm {:06}) from {}: a phone that still has this computer paired",
                    req.passkey, req.device
                );
                CODE_PAIRED.lock().unwrap().insert(req.device);
                tokio::spawn(async move {
                    tokio::time::sleep(CODE_PAIRING_WAIT).await;
                    undo_unused_code_pairing(&adapter, req.device).await;
                });
                Ok(())
            })
        }));
        let _agent = match session.register_agent(agent).await {
            Ok(handle) => Some(handle),
            Err(e) => {
                error!("{INNER_NAME}: couldn't register pairing agent: {e}");
                None
            }
        };
        // Dropping the handle unregisters the profile, so it lives until we return.
        let mut requests = std::pin::pin!(requests);

        info!(
            "{INNER_NAME}: Bluetooth name was {old_alias:?}. If it doesn't come back, run: bluetoothctl system-alias \"{old_alias}\""
        );
        // Phones connect without asking to pair only when the adapter has the
        // coded Quick Share name. Use it only while a phone nearby is sharing,
        // so the computer shows its own name the rest of the time.
        adapter.set_discoverable_timeout(0).await?;
        adapter.set_discoverable(true).await?;
        info!(
            "{INNER_NAME}: listening for RFCOMM {SERVICE_UUID} (channel {RFCOMM_CHANNEL}) on {} as {bt_name}",
            adapter.address().await?
        );

        // BLE advertisement, so the phone can find us without Wi-Fi. It's too
        // big for a legacy advertisement, so it goes out as an extended one.
        // Dropping the handle stops it, so it lives until we return.
        let mac = adapter.address().await?;
        let adv_data = gen_ble_advertisement(self.endpoint_id, &endpoint_info, mac.0, rand::random());
        let advertise = || async {
            let adv = Advertisement {
                advertisement_type: AdvType::Peripheral,
                service_data: [(COPRESENCE_UUID, adv_data.clone())].into(),
                discoverable: Some(true),
                secondary_channel: Some(SecondaryChannel::OneM),
                ..Default::default()
            };
            match adapter.advertise(adv).await {
                Ok(handle) => {
                    info!(
                        "{INNER_NAME}: BLE advertising {} bytes under {COPRESENCE_UUID}: {}",
                        adv_data.len(),
                        hex::encode(&adv_data)
                    );
                    Some(handle)
                }
                Err(e) => {
                    error!("{INNER_NAME}: couldn't start BLE advertising: {e}");
                    None
                }
            }
        };
        let mut visibility = self.visibility.clone();
        let mut visible = !matches!(*visibility.borrow_and_update(), crate::Visibility::Invisible);
        // Dropping the handle stops advertising.
        #[allow(unused_assignments)]
        let mut adv_handle = if visible {
            advertise().await
        } else {
            info!("{INNER_NAME}: hidden from others, not advertising");
            let _ = adapter.set_discoverable(old_discoverable).await;
            None
        };

        const CODED_FOR: std::time::Duration = std::time::Duration::from_secs(90);
        let mut nearby = self.nearby.lock().await;
        let mut coded_until: Option<tokio::time::Instant> = None;
        let result = loop {
            let deadline = coded_until;
            tokio::select! {
                _ = ctk.cancelled() => {
                    info!("{INNER_NAME}: tracker cancelled, stopping");
                    break Ok(());
                }
                changed = visibility.changed() => {
                    if changed.is_err() {
                        continue;
                    }
                    let now_visible =
                        !matches!(*visibility.borrow_and_update(), crate::Visibility::Invisible);
                    if now_visible == visible {
                        continue;
                    }
                    visible = now_visible;
                    if visible {
                        info!("{INNER_NAME}: visible again, advertising");
                        let _ = adapter.set_discoverable(true).await;
                        adv_handle = advertise().await;
                    } else {
                        info!("{INNER_NAME}: hidden from others, advertising stopped");
                        SHARING_NEARBY.store(false, std::sync::atomic::Ordering::SeqCst);
                        adv_handle = None;
                        let _ = adapter.set_discoverable(old_discoverable).await;
                        if coded_until.take().is_some() {
                            let _ = adapter.set_alias(old_alias.clone()).await;
                        }
                    }
                }
                ev = nearby.recv() => {
                    if matches!(ev, Err(tokio::sync::broadcast::error::RecvError::Closed)) {
                        continue;
                    }
                    if !visible {
                        continue;
                    }
                    SHARING_NEARBY.store(true, std::sync::atomic::Ordering::SeqCst);
                    if coded_until.is_none() {
                        info!("{INNER_NAME}: a phone nearby is sharing, using the Quick Share Bluetooth name");
                        if let Err(e) = adapter.set_alias(bt_name.clone()).await {
                            warn!("{INNER_NAME}: couldn't set the Bluetooth name: {e}");
                        }
                    }
                    coded_until = Some(tokio::time::Instant::now() + CODED_FOR);
                }
                _ = async move { tokio::time::sleep_until(deadline.unwrap()).await }, if deadline.is_some() => {
                    SHARING_NEARBY.store(false, std::sync::atomic::Ordering::SeqCst);
                    info!("{INNER_NAME}: nobody sharing nearby, Bluetooth name back to {old_alias:?}");
                    if let Err(e) = adapter.set_alias(old_alias.clone()).await {
                        warn!("{INNER_NAME}: couldn't restore the Bluetooth name: {e}");
                    }
                    coded_until = None;
                }
                request = requests.next() => {
                    let Some(request) = request else {
                        break Err(anyhow!("BlueZ closed the RFCOMM profile"));
                    };
                    let addr = request.device();
                    if !visible {
                        info!("{INNER_NAME}: hidden from others, refusing {addr}");
                        request.reject(bluer::rfcomm::ReqError::Rejected);
                        continue;
                    }
                    info!("{INNER_NAME}: connection request from {addr}");
                    match request.accept() {
                        Ok(stream) => {
                            info!("{INNER_NAME}: accepted {addr}");
                            let code_paired = CODE_PAIRED.lock().unwrap().remove(&addr);
                            if code_paired {
                                info!("{INNER_NAME}: keeping the pairing with {addr}: it's the phone that's sharing");
                            }
                            coded_until = coded_until.map(|_| tokio::time::Instant::now() + CODED_FOR);
                            let adapter = adapter.clone();
                            let sender = self.sender.clone();
                            tokio::spawn(async move {
                                handle_client(stream, addr.to_string(), sender).await;
                                forget_temporary_pairing(&adapter, addr).await;
                            });
                        }
                        Err(e) => error!("{INNER_NAME}: couldn't accept {addr}: {e}"),
                    }
                }
            }
        };

        SHARING_NEARBY.store(false, std::sync::atomic::Ordering::SeqCst);
        // Put the adapter back the way it was.
        for (what, r) in [
            ("discoverable", adapter.set_discoverable(old_discoverable).await),
            ("discoverable timeout", adapter.set_discoverable_timeout(old_timeout).await),
            ("name", adapter.set_alias(old_alias).await),
        ] {
            if let Err(e) = r {
                warn!("{INNER_NAME}: couldn't restore Bluetooth {what}: {e}");
            }
        }
        clear_adapter_state();
        result
    }
}

/// Where the adapter's own name and visibility are kept while we change them,
/// so a crashed or killed run can be undone by the next one.
fn adapter_state_file() -> Option<std::path::PathBuf> {
    let dir = std::env::var_os("XDG_STATE_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".local/state")))?;
    Some(dir.join("rqs").join("bluetooth-adapter"))
}

fn saved_adapter_state() -> Option<(String, bool, u32)> {
    let text = std::fs::read_to_string(adapter_state_file()?).ok()?;
    let mut lines = text.lines();
    let alias = lines.next()?.to_string();
    let discoverable = lines.next()? == "1";
    let timeout = lines.next()?.parse().ok()?;
    Some((alias, discoverable, timeout))
}

fn save_adapter_state(alias: &str, discoverable: bool, timeout: u32) {
    let Some(path) = adapter_state_file() else { return };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let text = format!("{alias}\n{}\n{timeout}\n", if discoverable { 1 } else { 0 });
    if let Err(e) = std::fs::write(&path, text) {
        warn!("{INNER_NAME}: couldn't save the Bluetooth name to {}: {e}", path.display());
    }
}

fn clear_adapter_state() {
    if let Some(path) = adapter_state_file() {
        let _ = std::fs::remove_file(path);
    }
}

/// To reach us, the phone pairs Just Works (no bonding). BlueZ keeps that
/// device afterwards, together with the phone's key for its rotating
/// Bluetooth LE addresses: from then on it shows every new address of the
/// phone as this one known device, and discovery (which reacts to new
/// devices) can't find the phone to send to it until BlueZ forgets it.
/// So forget it once the transfer is over, if our agent paired it and it
/// isn't a pairing the user made (those are trusted).
async fn forget_temporary_pairing(adapter: &bluer::Adapter, addr: bluer::Address) {
    if !TEMP_PAIRED.lock().unwrap().remove(&addr) {
        return;
    }
    let Ok(device) = adapter.device(addr) else {
        return;
    };
    if device.is_trusted().await.unwrap_or(true) {
        return;
    }
    match adapter.remove_device(addr).await {
        Ok(()) => info!("{INNER_NAME}: forgot the temporary pairing with {addr}"),
        Err(e) => debug!("{INNER_NAME}: couldn't forget the temporary pairing with {addr}: {e}"),
    }
}

/// A code pairing we accepted whose phone never connected to Quick Share:
/// undo it, so nothing stays paired that didn't come to share.
async fn undo_unused_code_pairing(adapter: &bluer::Adapter, addr: bluer::Address) {
    if !CODE_PAIRED.lock().unwrap().remove(&addr) {
        return;
    }
    let Ok(device) = adapter.device(addr) else {
        return;
    };
    if device.is_trusted().await.unwrap_or(true) {
        return;
    }
    match adapter.remove_device(addr).await {
        Ok(()) => info!("{INNER_NAME}: {addr} didn't connect to Quick Share, undid its pairing"),
        Err(e) => debug!("{INNER_NAME}: couldn't undo the pairing with {addr}: {e}"),
    }
}

/// Runs one Bluetooth connection through the same code as Wi-Fi connections.
async fn handle_client(stream: bluer::rfcomm::Stream, id: String, sender: Sender<ChannelMessage>) {
    let mut ir = InboundRequest::new(stream, id.clone(), sender.clone());
    ir.via_bluetooth = true;

    loop {
        if let Err(e) = ir.handle().await {
            if let Some(AppError::NotAnError) = e.downcast_ref() {
                break;
            }
            if ir.state.state != TransferState::Initial && ir.state.state != TransferState::Finished {
                let _ = sender.send(ChannelMessage {
                    id: id.clone(),
                    msg: channel::Message::Client(MessageClient {
                        kind: TransferKind::Inbound,
                        state: Some(TransferState::Disconnected),
                        metadata: Default::default(),
                    }),
                });
            }
            error!("{INNER_NAME}: error while handling {id}: {e} ({:?})", ir.state.state);
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_layout() {
        let info = [0x06u8, 1, 2, 3];
        let name = gen_bluetooth_name(*b"0M3S", &info);
        let bytes = URL_SAFE_NO_PAD.decode(name).unwrap();
        assert_eq!(bytes[0], 0x23);
        assert_eq!(&bytes[1..5], b"0M3S");
        assert_eq!(&bytes[5..8], &SERVICE_ID_HASH);
        assert_eq!(bytes[8], 0);
        assert_eq!(&bytes[9..15], &[0u8; 6]);
        assert_eq!(bytes[15], 4);
        assert_eq!(&bytes[16..], &info);
    }

    #[test]
    fn ble_advertisement_layout() {
        let info = [0x06u8, 1, 2, 3];
        let mac = [0x40, 0xD1, 0x33, 0x0C, 0x02, 0xD2];
        let adv = gen_ble_advertisement(*b"0M3S", &info, mac, [0xAB, 0xCD]);
        assert_eq!(adv[0], 0x48);
        assert_eq!(&adv[1..4], &SERVICE_ID_HASH);
        let len = u32::from_be_bytes(adv[4..8].try_into().unwrap()) as usize;
        let inner = &adv[8..8 + len];
        assert_eq!(inner[0], 0x23);
        assert_eq!(&inner[1..4], &SERVICE_ID_HASH);
        assert_eq!(&inner[4..8], b"0M3S");
        assert_eq!(inner[8], 4);
        assert_eq!(&inner[9..13], &info);
        assert_eq!(&inner[13..19], &mac);
        assert_eq!(&inner[19..], &[0, 0]);
        assert_eq!(&adv[8 + len..], &[0xAB, 0xCD]);
    }
}
