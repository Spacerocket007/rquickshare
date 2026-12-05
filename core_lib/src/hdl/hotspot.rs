//! A Wi-Fi hotspot offered to the phone as Quick Share's WIFI_HOTSPOT upgrade
//! medium.
//!
//! NetworkManager deletes Wi-Fi Direct groups it did not create, and cannot
//! run a hotspot on a second interface, so a small root helper (hostapd +
//! dnsmasq on a virtual interface "pkt0") runs it. The normal Wi-Fi connection
//! stays up; the hotspot uses the same channel.

use anyhow::anyhow;
use rand::Rng;

use super::wifi_direct::{host_command, run};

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
        let ssid = format!("DIRECT-{}-Packet", random(4));
        let password = random(16);
        info!("Hotspot: starting {ssid}");
        // Speed first: on a 2.4 GHz connection the helper pauses it for the
        // transfer to use 5 GHz. RQS_HOTSPOT_KEEP_WIFI=1 keeps it instead.
        let pref = if std::env::var("RQS_HOTSPOT_KEEP_WIFI").is_ok_and(|v| v == "1") {
            "keep"
        } else {
            "fast"
        };
        let out = run(&["pkexec", HELPER, "start", &ssid, &password, pref])
            .await
            .map_err(|e| anyhow!("hotspot helper failed (is it installed? build-aux/hotspot/install.sh): {e}"))?;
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

impl Drop for Hotspot {
    fn drop(&mut self) {
        info!("Hotspot: stopping {}", self.ssid);
        let _ = host_command(&["pkexec", HELPER, "stop"]).output();
    }
}
