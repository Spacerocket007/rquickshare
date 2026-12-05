//! A Wi-Fi hotspot run by NetworkManager, offered to the phone as Quick Share's
//! WIFI_HOTSPOT upgrade medium.
//!
//! NetworkManager deletes Wi-Fi Direct groups it did not create itself, so a
//! wpa_supplicant group cannot survive on a normal desktop. A hotspot that
//! NetworkManager runs itself is left alone.
//!
//! Preferred: a second virtual interface whose name starts with "pkt" (made
//! once per boot by root: `iw phy phy0 interface add pkt0 type __ap`), so the
//! normal Wi-Fi connection stays up. Without it the hotspot runs on the main
//! Wi-Fi interface, which pauses the normal connection during the transfer.

use std::path::Path;
use std::time::Duration;

use anyhow::anyhow;
use rand::Rng;

use super::wifi_direct::{host_command, run, wireless_iface};

const CON_NAME: &str = "packet-hotspot";

pub struct Hotspot {
    pub iface: String,
    pub ssid: String,
    pub password: String,
    pub frequency: i32,
    pub gateway: String,
    pub shares_main_iface: bool,
}

/// A virtual interface made for the hotspot ("pkt0"), if one exists.
fn hotspot_iface() -> Option<String> {
    let mut names: Vec<String> = std::fs::read_dir("/sys/class/net")
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("pkt") && Path::new(&format!("/sys/class/net/{n}/wireless")).exists())
        .collect();
    names.sort();
    names.into_iter().next()
}

fn random(n: usize) -> String {
    rand::rng()
        .sample_iter(&rand::distr::Alphanumeric)
        .take(n)
        .map(char::from)
        .collect()
}

fn channel_freq(band: &str, channel: u32) -> i32 {
    if band == "a" {
        5000 + 5 * channel as i32
    } else {
        2407 + 5 * channel as i32
    }
}

impl Hotspot {
    pub async fn start() -> Result<Self, anyhow::Error> {
        let (iface, shares_main_iface) = match hotspot_iface() {
            Some(i) => (i, false),
            None => {
                let wl = wireless_iface().ok_or_else(|| anyhow!("no Wi-Fi interface found"))?;
                warn!("Hotspot: no pkt0 interface, using {wl}; its normal connection pauses during the transfer");
                (wl, true)
            }
        };
        let ssid = format!("DIRECT-{}-Packet", random(4));
        let password = random(16);

        // 5 GHz first (149 = 5745 MHz is usable without radar checks in most
        // countries, 36 = 5180 MHz otherwise), then 2.4 GHz.
        let mut last_err = anyhow!("no channel worked");
        for (band, channel) in [("a", 149u32), ("a", 36), ("bg", 6)] {
            let _ = run(&["nmcli", "connection", "delete", CON_NAME]).await;
            let ch = channel.to_string();
            let add = run(&[
                "nmcli", "connection", "add", "type", "wifi", "ifname", &iface,
                "con-name", CON_NAME, "autoconnect", "no", "ssid", &ssid,
                "mode", "ap", "802-11-wireless.band", band, "802-11-wireless.channel", &ch,
                "wifi-sec.key-mgmt", "wpa-psk", "wifi-sec.psk", &password,
                "ipv4.method", "shared", "ipv6.method", "link-local",
            ])
            .await;
            if let Err(e) = add {
                last_err = e;
                continue;
            }
            info!("Hotspot: starting {ssid} on {iface}, channel {channel}");
            match run(&["nmcli", "--wait", "15", "connection", "up", CON_NAME]).await {
                Ok(_) => {
                    let gateway = gateway(&iface).await?;
                    let frequency = channel_freq(band, channel);
                    info!("Hotspot: {ssid} up on {iface}, {frequency} MHz, gateway {gateway}");
                    return Ok(Self {
                        iface,
                        ssid,
                        password,
                        frequency,
                        gateway,
                        shares_main_iface,
                    });
                }
                Err(e) => {
                    warn!("Hotspot: channel {channel} failed: {e}");
                    last_err = e;
                }
            }
        }
        let _ = run(&["nmcli", "connection", "delete", CON_NAME]).await;
        Err(last_err)
    }
}

/// The hotspot's own IPv4 address ("ipv4.method shared" gives 10.42.x.1).
async fn gateway(iface: &str) -> Result<String, anyhow::Error> {
    for _ in 0..25 {
        if let Ok(out) = run(&["nmcli", "-g", "IP4.ADDRESS", "device", "show", iface]).await {
            if let Some(addr) = out.lines().next().and_then(|l| l.split('/').next()) {
                if !addr.is_empty() {
                    return Ok(addr.to_string());
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Err(anyhow!("the hotspot got no IPv4 address"))
}

impl Drop for Hotspot {
    fn drop(&mut self) {
        info!("Hotspot: stopping {}", self.ssid);
        // Deleting the connection also takes the hotspot down; NetworkManager
        // then reconnects the normal Wi-Fi if it shared the interface.
        let _ = host_command(&["nmcli", "connection", "delete", CON_NAME]).output();
    }
}
