//! Joining the Wi-Fi network a phone offers for a transfer.
//!
//! When we send, the phone receives, and the receiver hosts the fast link:
//! it starts a hotspot (or a Wi-Fi Direct group, which also accepts plain
//! Wi-Fi clients) and sends us its name and password. We join it through
//! NetworkManager like any network, then open a TCP connection to the phone.
//! Dropping the link removes the connection again; NetworkManager then goes
//! back to the usual network by itself.

use std::time::Duration;

use anyhow::anyhow;

use super::wifi_direct::{host_command, run, wireless_iface};

/// NetworkManager connection name, so it never clashes with the user's own.
const CONNECTION_NAME: &str = "Packet phone link";

pub(super) struct PhoneLink {
    pub iface: String,
}

impl PhoneLink {
    pub async fn join(ssid: &str, password: &str, mhz: i32) -> Result<Self, anyhow::Error> {
        let iface = wireless_iface().ok_or_else(|| anyhow!("no Wi-Fi adapter"))?;
        info!("PhoneLink: joining {ssid} ({mhz} MHz) on {iface}");

        // A connection left behind by an earlier run would have old details.
        let _ = run(&["nmcli", "connection", "delete", "id", CONNECTION_NAME]).await;

        // The phone's network was created a moment ago and our Wi-Fi hasn't
        // seen it in a scan yet. A profile for a hidden network with the
        // exact band and channel makes NetworkManager look for it directly.
        let mut args: Vec<String> = [
            "nmcli",
            "connection",
            "add",
            "type",
            "wifi",
            "ifname",
            &iface,
            "con-name",
            CONNECTION_NAME,
            "ssid",
            ssid,
            "wifi-sec.key-mgmt",
            "wpa-psk",
            "wifi-sec.psk",
            password,
            "802-11-wireless.hidden",
            "yes",
            "connection.autoconnect",
            "no",
            "ipv6.method",
            "ignore",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        if let Some((band, channel)) = band_channel(mhz) {
            args.extend(
                ["802-11-wireless.band", band, "802-11-wireless.channel"]
                    .iter()
                    .map(|s| s.to_string()),
            );
            args.push(channel.to_string());
        }
        let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        run(&refs)
            .await
            .map_err(|e| anyhow!(e.to_string().replace(password, "***")))?;

        let link = PhoneLink {
            iface: iface.clone(),
        };
        let mut last_err = anyhow!("not tried");
        // The phone may need a few seconds to start its network.
        for _ in 0..3 {
            match run(&[
                "nmcli",
                "--wait",
                "20",
                "connection",
                "up",
                "id",
                CONNECTION_NAME,
            ])
            .await
            {
                Ok(_) => {
                    info!("PhoneLink: joined {ssid}");
                    return Ok(link);
                }
                Err(e) => {
                    last_err = e;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
        Err(anyhow!("joining {ssid}: {last_err}"))
    }

    /// The phone's address on its network: the default gateway of our
    /// interface, read from the kernel's routing table.
    pub async fn gateway(&self) -> Option<std::net::Ipv4Addr> {
        for _ in 0..50 {
            if let Some(gw) = default_gateway(&self.iface) {
                return Some(gw);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        None
    }
}

/// NetworkManager's band ("a" or "bg") and channel for a frequency in MHz.
fn band_channel(mhz: i32) -> Option<(&'static str, i32)> {
    match mhz {
        2412..=2472 => Some(("bg", (mhz - 2407) / 5)),
        2484 => Some(("bg", 14)),
        5160..=5885 => Some(("a", (mhz - 5000) / 5)),
        _ => None,
    }
}

fn default_gateway(iface: &str) -> Option<std::net::Ipv4Addr> {
    let routes = std::fs::read_to_string("/proc/net/route").ok()?;
    routes.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 3 || f[0] != iface || f[1] != "00000000" {
            return None;
        }
        let gw = u32::from_str_radix(f[2], 16).ok()?;
        (gw != 0).then(|| std::net::Ipv4Addr::from(gw.swap_bytes()))
    })
}

impl Drop for PhoneLink {
    fn drop(&mut self) {
        info!("PhoneLink: leaving the phone's network");
        let _ = host_command(&["nmcli", "connection", "delete", "id", CONNECTION_NAME]).output();
        // Back to the usual network right away, without waiting for it.
        let _ = host_command(&["nmcli", "--wait", "0", "device", "connect", &self.iface]).output();
    }
}
