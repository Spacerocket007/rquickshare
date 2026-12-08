//! A Wi-Fi hotspot offered to the phone as Quick Share's WIFI_HOTSPOT upgrade
//! medium.
//!
//! NetworkManager deletes Wi-Fi Direct groups it did not create, and cannot
//! run a hotspot on a second interface, so a small root helper (hostapd +
//! dnsmasq on a virtual interface "pkt0") runs it. The normal Wi-Fi connection
//! stays up; the hotspot uses the same channel.

use anyhow::anyhow;
use rand::Rng;

use super::wifi_direct::{host_command, run, wireless_iface};

pub struct Hotspot {
    pub iface: String,
    pub ssid: String,
    pub password: String,
    pub frequency: i32,
    pub gateway: String,
    pub shares_main_iface: bool,
}

fn random(n: usize) -> String {
    rand::rng()
        .sample_iter(&rand::distr::Alphanumeric)
        .take(n)
        .map(char::from)
        .collect()
}

const HELPER: &str = "/usr/local/libexec/packet-hotspot";

impl Hotspot {
    /// Starts the hotspot through the root helper (installed once with
    /// build-aux/hotspot/install.sh; polkit lets the active user run it).
    pub async fn start() -> Result<Self, anyhow::Error> {
        // Speed first: on a 2.4 GHz connection the helper pauses it for the
        // transfer to use 5 GHz. The "keep Wi-Fi" setting keeps it instead.
        let pref = if crate::config::keep_wifi() {
            "keep"
        } else {
            "fast"
        };
        Self::start_with(format!("DIRECT-{}-Packet", random(4)), random(16), pref).await
    }

    async fn start_with(
        ssid: String,
        password: String,
        pref: &str,
    ) -> Result<Self, anyhow::Error> {
        info!("Hotspot: starting {ssid}");
        let args = ["pkexec", HELPER, "start", ssid.as_str(), password.as_str(), pref];
        let mut tries = 0;
        let out = loop {
            tries += 1;
            match run(&args).await {
                Ok(out) => break out,
                // NetworkManager can still hold the hotspot's new interface
                // for a moment: hostapd then can't take it ("Match already
                // configured"). The next try gets a fresh one.
                Err(e) if tries < 3 && e.to_string().contains("Match already configured") => {
                    warn!("Hotspot: the Wi-Fi card was still busy, trying again ({tries})");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
                Err(e) => {
                    return Err(anyhow!(
                        "hotspot helper failed (is it installed? build-aux/hotspot/install.sh): {e}"
                    ))
                }
            }
        };
        let field = |k: &str| {
            out.split_whitespace()
                .find_map(|kv| kv.strip_prefix(&format!("{k}=")).map(str::to_string))
        };
        let iface = field("iface").ok_or_else(|| anyhow!("helper output: {out}"))?;
        let frequency = field("freq").and_then(|f| f.parse().ok()).unwrap_or(-1);
        let gateway = field("gateway").ok_or_else(|| anyhow!("helper output: {out}"))?;
        let width = field("width").unwrap_or_else(|| "?".into());
        info!("Hotspot: {ssid} up on {iface}, {frequency} MHz, {width} MHz wide, gateway {gateway}");
        Ok(Self {
            iface,
            ssid,
            password,
            frequency,
            gateway,
            shares_main_iface: false,
        })
    }
}

/// Packet's own Wi-Fi: the hotspot under a fixed name and password. A phone
/// that has joined it once and chose "always connect" joins it again by
/// itself (in about 5 s when it has no other Wi-Fi), or right away from the
/// QR code. As its main network, it gives the phone Wi-Fi-sized network
/// buffers: on weak mobile data (2G) Android caps every transfer to the
/// phone at 6-8 MB/s, even direct Wi-Fi. The files then go over this network.
/// Uses a free 5 GHz channel, 80 MHz wide when it can, and pauses the
/// computer's own Wi-Fi meanwhile. Stops when dropped (which blocks for a
/// moment: drop it off the UI thread).
pub struct PacketWifi {
    hotspot: Hotspot,
}

/// Packet's own Wi-Fi while it's up, as a send describes it to the phone:
/// the phone then moves the transfer onto it (Wi-Fi LAN), which works in
/// the background, unlike a connection the phone has to take there first.
#[derive(Clone, Debug)]
pub(crate) struct PacketWifiInfo {
    pub bssid: String,
    pub ip: [u8; 4],
    pub mhz: i32,
}

static PACKET_WIFI_INFO: std::sync::Mutex<Option<PacketWifiInfo>> = std::sync::Mutex::new(None);

/// Set while Packet's own Wi-Fi is up.
pub(crate) fn packet_wifi_info() -> Option<PacketWifiInfo> {
    PACKET_WIFI_INFO.lock().ok().and_then(|info| info.clone())
}

impl Drop for PacketWifi {
    fn drop(&mut self) {
        if let Ok(mut info) = PACKET_WIFI_INFO.lock() {
            *info = None;
        }
    }
}

impl PacketWifi {
    /// `ssid`: letters, digits and "-", up to 32. `password`: 8 to 63 letters
    /// and digits (what the helper accepts).
    pub async fn start(ssid: &str, password: &str) -> Result<Self, anyhow::Error> {
        settle_wifi().await;
        let hotspot = Hotspot::start_with(ssid.to_string(), password.to_string(), "fast").await?;
        let bssid = std::fs::read_to_string(format!("/sys/class/net/{}/address", hotspot.iface))
            .map(|a| a.trim().to_string())
            .unwrap_or_default();
        let ip = hotspot
            .gateway
            .parse::<std::net::Ipv4Addr>()
            .map(|a| a.octets())
            .unwrap_or([0; 4]);
        if let Ok(mut info) = PACKET_WIFI_INFO.lock() {
            *info = Some(PacketWifiInfo {
                bssid,
                ip,
                mhz: hotspot.frequency,
            });
        }
        Ok(Self { hotspot })
    }

    /// The computer's address on it, e.g. 10.42.99.1.
    pub fn gateway(&self) -> &str {
        &self.hotspot.gateway
    }

    /// Whether an address is on this network (the same /24 as the gateway):
    /// a phone found there joined Packet's Wi-Fi.
    pub fn has_address(&self, ip: &str) -> bool {
        same_net(ip, &self.hotspot.gateway)
    }

    /// The devices on Packet's Wi-Fi right now, as the hotspot itself sees
    /// them: a phone shows up as soon as it has joined, whether or not its
    /// Quick Share is listening (which finding it to send needs). Owns what
    /// it needs, so it can run on another thread.
    pub fn stations(&self) -> impl std::future::Future<Output = Vec<String>> + Send + 'static {
        let iface = self.hotspot.iface.clone();
        let gateway = self.hotspot.gateway.clone();
        async move {
            // Joined with the right password ("authorized"), by Wi-Fi address.
            if let Ok(out) = run(&["iw", "dev", &iface, "station", "dump"]).await {
                let mut found = Vec::new();
                let mut current: Option<String> = None;
                for line in out.lines().map(str::trim) {
                    if let Some(rest) = line.strip_prefix("Station ") {
                        current = rest.split_whitespace().next().map(str::to_string);
                    } else if line.starts_with("authorized:") && line.ends_with("yes") {
                        if let Some(mac) = current.take() {
                            found.push(mac);
                        }
                    }
                }
                return found;
            }
            // Without iw: the computer's neighbour table, by address.
            let table = std::fs::read_to_string("/proc/net/arp").unwrap_or_default();
            table
                .lines()
                .skip(1)
                .filter_map(|line| {
                    // IP address, HW type, flags, HW address, mask, device
                    let f: Vec<&str> = line.split_whitespace().collect();
                    let known = f.len() >= 6
                        && f[5] == iface
                        && f[2] != "0x0"
                        && f[3] != "00:00:00:00:00:00"
                        && same_net(f[0], &gateway);
                    known.then(|| f[0].to_string())
                })
                .collect()
        }
    }
}

/// `ip` is on the gateway's /24 and isn't the gateway itself.
fn same_net(ip: &str, gateway: &str) -> bool {
    let prefix = |a: &str| a.rsplit_once('.').map(|(p, _)| p.to_string());
    match (prefix(ip), prefix(gateway)) {
        (Some(a), Some(b)) => a == b && ip != gateway,
        _ => false,
    }
}

/// A previous run that ended without stopping its hotspot (a crash) leaves
/// the hotspot on and the computer's own Wi-Fi paused: stop it, which also
/// brings that Wi-Fi back. Only at startup, when no transfer can be using it.
pub(super) async fn stop_leftover() {
    if !std::path::Path::new("/sys/class/net/pkt0").exists() {
        return;
    }
    info!("Hotspot: a previous run left it on, stopping it");
    if let Err(e) = run(&["pkexec", HELPER, "stop"]).await {
        warn!("Hotspot: couldn't stop the leftover hotspot: {e}");
    }
}

/// Waits (up to 15 s) while the computer's Wi-Fi is still connecting, e.g.
/// going back to its usual network right after a send left the phone's. The
/// helper pauses a connected Wi-Fi and brings it back afterwards, but can't
/// tell one that's still connecting, which would then fight the hotspot for
/// the Wi-Fi card.
async fn settle_wifi() {
    let Some(iface) = wireless_iface() else {
        return;
    };
    let prefix = format!("{iface}:");
    for i in 0..30 {
        let state = run(&["nmcli", "-t", "-f", "DEVICE,STATE", "device"])
            .await
            .ok()
            .and_then(|out| {
                out.lines()
                    .find_map(|l| l.strip_prefix(&prefix).map(str::to_string))
            })
            .unwrap_or_default();
        if !(state.starts_with("connecting") || state.starts_with("deactivating")) {
            if i > 0 {
                info!("Hotspot: {iface} is {state} now");
            }
            return;
        }
        if i == 0 {
            info!("Hotspot: waiting for {iface} to finish connecting first");
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

impl Drop for Hotspot {
    fn drop(&mut self) {
        info!("Hotspot: stopping {}", self.ssid);
        match host_command(&["pkexec", HELPER, "stop"]).output() {
            Ok(out) if out.status.success() => info!("Hotspot: {} stopped", self.ssid),
            Ok(out) => warn!(
                "Hotspot: stopping {} failed ({}): {}",
                self.ssid,
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ),
            Err(e) => warn!("Hotspot: couldn't run the helper to stop {}: {e}", self.ssid),
        }
    }
}
