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
    pub async fn join(ssid: &str, password: &str) -> Result<Self, anyhow::Error> {
        let iface = wireless_iface().ok_or_else(|| anyhow!("no Wi-Fi adapter"))?;
        info!("PhoneLink: joining {ssid} on {iface}");

        // A connection left behind by an earlier run would have old details.
        let _ = run(&["nmcli", "connection", "delete", "id", CONNECTION_NAME]).await;
        // The phone's network is brand new: look for it first.
        let _ = run(&[
            "nmcli", "--wait", "10", "device", "wifi", "rescan", "ifname", &iface, "ssid", ssid,
        ])
        .await;

        let link = PhoneLink {
            iface: iface.clone(),
        };
        let mut last_err = anyhow!("not tried");
        for hidden in ["no", "yes"] {
            match run(&[
                "nmcli",
                "--wait",
                "25",
                "device",
                "wifi",
                "connect",
                ssid,
                "password",
                password,
                "ifname",
                &iface,
                "name",
                CONNECTION_NAME,
                "hidden",
                hidden,
            ])
            .await
            {
                Ok(_) => {
                    info!("PhoneLink: joined {ssid}");
                    return Ok(link);
                }
                Err(e) => {
                    let _ = run(&["nmcli", "connection", "delete", "id", CONNECTION_NAME]).await;
                    // The error repeats the command line: keep the password out of logs.
                    last_err = anyhow!(e.to_string().replace(password, "***"));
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
