//! Runtime switches set by the app (its settings), with environment
//! variables as overrides for testing.

use std::sync::atomic::{AtomicBool, Ordering};

static OFFLINE_TRANSFERS: AtomicBool = AtomicBool::new(false);
static KEEP_WIFI: AtomicBool = AtomicBool::new(false);
static PREFER_DIRECT: AtomicBool = AtomicBool::new(false);
static SEND_2G: AtomicBool = AtomicBool::new(false);
static LOOK_ON_PACKET_WIFI: AtomicBool = AtomicBool::new(false);

/// Transfers without a shared network: accept phones over Bluetooth, then
/// move the transfer to a Wi-Fi hotspot run by this computer.
/// `keep_wifi`: keep a 2.4 GHz Wi-Fi connection up during the transfer
/// (slower) instead of pausing it for a 5 GHz hotspot.
/// Bluetooth changes apply when the service is started again.
pub fn set_offline_transfers(enabled: bool, keep_wifi: bool) {
    OFFLINE_TRANSFERS.store(enabled, Ordering::Relaxed);
    KEEP_WIFI.store(keep_wifi, Ordering::Relaxed);
}

fn env_is(name: &str, value: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v == value)
}

pub(crate) fn bluetooth_enabled() -> bool {
    env_is("RQS_BLUETOOTH", "1") || OFFLINE_TRANSFERS.load(Ordering::Relaxed)
}

pub(crate) fn advertise_wifi_direct() -> bool {
    env_is("RQS_ADVERTISE_WIFI_DIRECT", "1") || OFFLINE_TRANSFERS.load(Ordering::Relaxed)
}

/// How to upgrade a Bluetooth connection: "hotspot", "host" (Wi-Fi Direct),
/// "request" (ask the phone to host), or none.
pub(crate) fn upgrade_mode() -> Option<String> {
    match std::env::var("RQS_BWU") {
        Ok(v) if !v.is_empty() => Some(v),
        _ if OFFLINE_TRANSFERS.load(Ordering::Relaxed) => Some("hotspot".into()),
        _ => None,
    }
}

pub(crate) fn keep_wifi() -> bool {
    env_is("RQS_HOTSPOT_KEEP_WIFI", "1") || KEEP_WIFI.load(Ordering::Relaxed)
}

/// Don't announce this device on the local network, so phones always reach it
/// over Bluetooth and then the direct hotspot (one wireless hop instead of two
/// through the router). Applies when the service is started again.
pub fn set_prefer_direct(enabled: bool) {
    PREFER_DIRECT.store(enabled, Ordering::Relaxed);
}

pub(crate) fn announce_on_network() -> bool {
    !(PREFER_DIRECT.load(Ordering::Relaxed) && bluetooth_enabled())
}

/// While Packet's own Wi-Fi is up: look for phones on the local network too
/// (the phone that joined it), also with direct Wi-Fi preferred. Applies
/// when the search is started again.
pub fn set_look_on_packet_wifi(enabled: bool) {
    LOOK_ON_PACKET_WIFI.store(enabled, Ordering::Relaxed);
}

pub(crate) fn look_on_packet_wifi() -> bool {
    LOOK_ON_PACKET_WIFI.load(Ordering::Relaxed)
}

/// For the next sends: ask the phone for a 2.4 GHz link (when its Wi-Fi is on
/// a radar channel, see `wifi_radar_channel`).
pub fn set_send_over_2g(enabled: bool) {
    SEND_2G.store(enabled, Ordering::Relaxed);
}

pub(crate) fn send_over_2g() -> bool {
    SEND_2G.load(Ordering::Relaxed)
}
