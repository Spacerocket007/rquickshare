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

/// NetworkManager connection names start with this, so they never clash
/// with the user's own. Each join gets its own (with the phone's network
/// name), so a join left over from a cancelled transfer can't remove the
/// profile the next transfer is using.
const CONNECTION_PREFIX: &str = "Packet phone link";

pub(super) struct PhoneLink {
    pub iface: String,
    name: String,
}

/// Removes every profile an earlier join left behind (a crash, or a join
/// still running for a transfer that was cancelled).
/// Returns how many there were.
pub(super) async fn delete_old_profiles() -> usize {
    let Ok(out) = run(&["nmcli", "-t", "-f", "NAME", "connection", "show"]).await else {
        return 0;
    };
    let mut n = 0;
    for name in out.lines().filter(|l| l.starts_with(CONNECTION_PREFIX)) {
        let _ = run(&["nmcli", "connection", "delete", "id", name]).await;
        n += 1;
    }
    n
}

/// After a crash: off any phone's network, and back on the usual one.
pub(super) async fn leave_leftover() {
    if delete_old_profiles().await == 0 {
        return;
    }
    info!("PhoneLink: a previous run left the computer on a phone's network, leaving it");
    if let Some(iface) = wireless_iface() {
        let _ = run(&["nmcli", "--wait", "0", "device", "connect", &iface]).await;
        let _ = run(&["nmcli", "device", "set", &iface, "autoconnect", "yes"]).await;
    }
}

impl PhoneLink {
    pub async fn join(ssid: &str, password: &str, mhz: i32) -> Result<Self, anyhow::Error> {
        let iface = wireless_iface().ok_or_else(|| anyhow!("no Wi-Fi adapter"))?;
        info!("PhoneLink: joining {ssid} ({mhz} MHz) on {iface}");

        // Connections left behind earlier would have old details, and a
        // leftover join would fight this one for the Wi-Fi.
        delete_old_profiles().await;
        let name = format!("{CONNECTION_PREFIX} {ssid}");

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
            &name,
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
            name: name.clone(),
        };
        // Joining the phone's network replaces the usual one anyway (one
        // Wi-Fi card, one network). Disconnecting first, on purpose, keeps
        // NetworkManager from reconnecting to the usual network in the
        // middle of the join ("the base network connection was
        // interrupted"): after a manual disconnect it won't auto-connect
        // that device again until we ask it to. Drop reconnects it, also
        // when the join fails.
        info!("PhoneLink: disconnecting {iface} from the usual network for the transfer");
        let _ = run(&["nmcli", "--wait", "5", "device", "disconnect", &iface]).await;

        let mut last_err = anyhow!("not tried");
        // The phone may need a few seconds to start its network. A search
        // that hasn't found it after 10 s rarely does (one ran 18 s for
        // nothing; the next found it in 8), and the phone gives up about
        // 25 s after its offer: so start a fresh search every 10 s.
        let pinned = band_channel(mhz).is_some();
        for attempt in 1..=3 {
            // The first try looks on the channel the phone named. If that
            // fails, the phone may have moved its network (it can, when it
            // leaves its own Wi-Fi at that moment): search every channel.
            if attempt == 2 && pinned {
                info!("PhoneLink: searching every channel for {ssid}");
                let _ = run(&[
                    "nmcli",
                    "connection",
                    "modify",
                    "id",
                    &name,
                    "802-11-wireless.channel",
                    "0",
                    "802-11-wireless.band",
                    "",
                ])
                .await;
            }
            // On its channel the phone's network is usually there within
            // 7 s; one that isn't has most likely moved: switch to searching
            // every channel early enough, before the phone gives up (it gave
            // up 18 s after its offer once).
            let wait = if attempt == 1 && pinned { "7" } else { "10" };
            match run(&[
                "nmcli",
                "--wait",
                wait,
                "connection",
                "up",
                "id",
                &name,
            ])
            .await
            {
                Ok(_) => {
                    info!("PhoneLink: joined {ssid}");
                    // Which channel the phone's network really is on, for the
                    // log: a phone that just left its own Wi-Fi seems to put
                    // it elsewhere than it said. Not in the way of the transfer.
                    let (iface, ssid) = (iface.clone(), ssid.to_string());
                    tokio::spawn(async move {
                        let freq = run(&[
                            "nmcli", "-t", "-f", "IN-USE,FREQ", "device", "wifi", "list",
                            "--rescan", "no", "ifname", &iface,
                        ])
                        .await
                        .ok()
                        .and_then(|o| o.lines().find_map(|l| l.strip_prefix("*:")).map(str::to_string));
                        info!(
                            "PhoneLink: {ssid} is on {} (the phone said {mhz} MHz, try {attempt})",
                            freq.as_deref().unwrap_or("an unknown channel")
                        );
                    });
                    return Ok(link);
                }
                Err(e) => {
                    // Why NetworkManager couldn't join: needed to tell a
                    // phone that never started its network from one we
                    // couldn't see or that refused us.
                    warn!("PhoneLink: try {attempt} didn't get onto {ssid}: {e}");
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
        let _ = host_command(&["nmcli", "connection", "delete", "id", &self.name]).output();
        // Back to the usual network right away, without waiting for it.
        let _ = host_command(&["nmcli", "--wait", "0", "device", "connect", &self.iface]).output();
        // The join's "device disconnect" turned NetworkManager's automatic
        // reconnecting off for this device, and the request above fails
        // when the usual network isn't there right now (a router
        // restarting): turn it back on, so it reconnects once it is.
        let _ = host_command(&["nmcli", "device", "set", &self.iface, "autoconnect", "yes"]).output();
    }
}
