//! Wi-Fi Direct group owner (GO) on the laptop, for the bandwidth upgrade.
//!
//! The laptop hosts a Wi-Fi Direct group through the system wpa_supplicant
//! (wpa_cli), next to the normal Wi-Fi connection. The phone then joins it
//! and the transfer moves from Bluetooth to Wi-Fi.
//!
//! Requirements on the host: wpa_supplicant with P2P support, wpa_cli, and
//! permission to use its control socket (the `netdev` group on Debian, Ubuntu
//! and Pop!_OS). Inside Flatpak the commands run on the host through
//! `flatpak-spawn --host`, which needs `--talk-name=org.freedesktop.Flatpak`.

use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, Context};

/// A running group. Removed again when dropped.
#[derive(Debug)]
pub struct WifiDirectGroup {
    pub p2p_dev: String,
    pub iface: String,
    pub ssid: String,
    pub passphrase: String,
    pub frequency: i32,
    pub ipv6_link_local: Option<[u8; 16]>,
    nm_unmanaged: bool,
}

fn in_flatpak() -> bool {
    Path::new("/.flatpak-info").exists()
}

/// Builds a command that runs on the host, also from inside Flatpak.
pub(super) fn host_command(args: &[&str]) -> std::process::Command {
    if in_flatpak() {
        let mut c = std::process::Command::new("flatpak-spawn");
        c.arg("--host").args(args);
        c
    } else {
        let mut c = std::process::Command::new(args[0]);
        c.args(&args[1..]);
        c
    }
}

/// Runs a host command and returns its trimmed stdout.
pub(super) async fn run(args: &[&str]) -> Result<String, anyhow::Error> {
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let out = tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        host_command(&refs).output()
    })
    .await?
    .with_context(|| format!("could not run {}", args.join(" ")))?;

    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(anyhow!("{} failed: {} {}", args.join(" "), stdout, stderr));
    }
    Ok(stdout)
}

async fn wpa_cli(iface: &str, cmd: &[&str]) -> Result<String, anyhow::Error> {
    let mut args = vec!["wpa_cli", "-i", iface];
    args.extend_from_slice(cmd);
    let out = run(&args).await?;
    if out == "FAIL" || out.starts_with("Failed to connect") {
        return Err(anyhow!("wpa_cli -i {} {}: {}", iface, cmd.join(" "), out));
    }
    Ok(out)
}

/// The first wireless interface (the one with a `wireless` folder in sysfs),
/// skipping Wi-Fi Direct group interfaces.
pub(super) fn wireless_iface() -> Option<String> {
    let mut names: Vec<String> = std::fs::read_dir("/sys/class/net")
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| !n.starts_with("p2p-") && !n.starts_with("pkt") && Path::new(&format!("/sys/class/net/{n}/wireless")).exists())
        .collect();
    names.sort();
    names.into_iter().next()
}

fn group_ifaces(wl: &str) -> Vec<String> {
    let prefix = format!("p2p-{wl}-");
    std::fs::read_dir("/sys/class/net")
        .map(|d| {
            d.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| n.starts_with(&prefix))
                .collect()
        })
        .unwrap_or_default()
}

fn has_carrier(iface: &str) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{iface}/carrier"))
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

/// The fe80:: address of an interface, from /proc/net/if_inet6.
fn ipv6_link_local(iface: &str) -> Option<[u8; 16]> {
    let text = std::fs::read_to_string("/proc/net/if_inet6").ok()?;
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 || cols[5] != iface || !cols[0].starts_with("fe80") {
            continue;
        }
        let mut addr = [0u8; 16];
        for (i, b) in addr.iter_mut().enumerate() {
            *b = u8::from_str_radix(&cols[0][i * 2..i * 2 + 2], 16).ok()?;
        }
        return Some(addr);
    }
    None
}

fn status_value(status: &str, key: &str) -> Option<String> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")).map(|v| v.to_string()))
}

impl WifiDirectGroup {
    /// Starts a group, preferring 5 GHz. Tries each band in turn and keeps the
    /// first group that stays up for two seconds.
    pub async fn start() -> Result<Self, anyhow::Error> {
        let wl = wireless_iface().ok_or_else(|| anyhow!("no Wi-Fi interface found"))?;
        let p2p_dev = format!("p2p-dev-{wl}");
        info!("WifiDirect: using {wl} / {p2p_dev}");

        // wpa_supplicant only lets root and the netdev group talk to it.
        if let Err(e) = wpa_cli(&p2p_dev, &["ping"]).await {
            return Err(anyhow!(
                "no access to wpa_supplicant ({e}). One-time fix: \
                 `sudo usermod -aG netdev $USER`, then reboot"
            ));
        }

        // Groups left over from an earlier run would block the new one.
        for old in group_ifaces(&wl) {
            let _ = wpa_cli(&p2p_dev, &["p2p_group_remove", &old]).await;
        }

        // NetworkManager tears down groups it did not start itself.
        let nm_unmanaged = run(&["nmcli", "device", "set", &p2p_dev, "managed", "no"])
            .await
            .map_err(|e| warn!("WifiDirect: could not hand {p2p_dev} over from NetworkManager: {e}"))
            .is_ok();
        if nm_unmanaged {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }

        // Lets the phone get an IPv4 address during the WPA handshake, so it
        // does not wait for DHCP. The connection itself uses IPv6 link-local.
        for (k, v) in [
            ("ip_addr_go", "192.168.49.1"),
            ("ip_addr_mask", "255.255.255.0"),
            ("ip_addr_start", "192.168.49.2"),
            ("ip_addr_end", "192.168.49.100"),
        ] {
            if let Err(e) = wpa_cli(&p2p_dev, &["set", k, v]).await {
                debug!("WifiDirect: set {k}: {e}");
            }
        }

        let station_freq = wpa_cli(&wl, &["status"])
            .await
            .ok()
            .and_then(|s| status_value(&s, "freq"));

        // "5" lets wpa_supplicant pick a 5 GHz channel it may host on.
        let mut attempts: Vec<String> = vec!["5".into(), "5".into()];
        if let Some(f) = station_freq {
            attempts.push(f);
        }
        attempts.push("2".into());

        let mut group = Self {
            p2p_dev,
            iface: String::new(),
            ssid: String::new(),
            passphrase: String::new(),
            frequency: 0,
            ipv6_link_local: None,
            nm_unmanaged,
        };

        for (n, freq) in attempts.iter().enumerate() {
            match group.try_start(&wl, freq, n > 0).await {
                Ok(()) => return Ok(group),
                Err(e) => warn!("WifiDirect: attempt {} (freq={freq}) failed: {e}", n + 1),
            }
        }
        Err(anyhow!("could not start a Wi-Fi Direct group"))
    }

    async fn try_start(&mut self, wl: &str, freq: &str, slow: bool) -> Result<(), anyhow::Error> {
        let before = group_ifaces(wl);

        // In tests the group only survived with debug logging on, which slows
        // wpa_supplicant down. Retries use that as a workaround.
        if slow {
            let _ = wpa_cli(&self.p2p_dev, &["log_level", "DEBUG"]).await;
        }
        let added = wpa_cli(&self.p2p_dev, &["p2p_group_add", &format!("freq={freq}")]).await;
        let result = async {
            added?;
            // Wait for the new group interface to get a carrier.
            let mut iface = None;
            for _ in 0..30 {
                tokio::time::sleep(Duration::from_millis(200)).await;
                iface = group_ifaces(wl)
                    .into_iter()
                    .find(|i| !before.contains(i) && has_carrier(i));
                if iface.is_some() {
                    break;
                }
            }
            let iface = iface.ok_or_else(|| anyhow!("group interface never came up"))?;

            // It has to stay up.
            for _ in 0..8 {
                tokio::time::sleep(Duration::from_millis(250)).await;
                if !has_carrier(&iface) {
                    let _ = wpa_cli(&self.p2p_dev, &["p2p_group_remove", &iface]).await;
                    return Err(anyhow!("{iface} lost its carrier right after starting"));
                }
            }
            Ok(iface)
        }
        .await;
        if slow {
            let _ = wpa_cli(&self.p2p_dev, &["log_level", "INFO"]).await;
        }
        let iface = result?;

        let status = wpa_cli(&iface, &["status"]).await?;
        let ssid = status_value(&status, "ssid").ok_or_else(|| anyhow!("no ssid in status"))?;
        let frequency: i32 = status_value(&status, "freq")
            .and_then(|f| f.parse().ok())
            .unwrap_or(-1);
        let passphrase = wpa_cli(&iface, &["p2p_get_passphrase"]).await?;

        let mut ipv6 = None;
        for _ in 0..20 {
            ipv6 = ipv6_link_local(&iface);
            if ipv6.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        info!(
            "WifiDirect: group {iface} up, ssid={ssid} freq={frequency} ipv6_ll={}",
            ipv6.map(|a| std::net::Ipv6Addr::from(a).to_string())
                .unwrap_or_else(|| "none".into())
        );
        self.iface = iface;
        self.ssid = ssid;
        self.passphrase = passphrase;
        self.frequency = frequency;
        self.ipv6_link_local = ipv6;
        Ok(())
    }

    /// Interface index, for binding the listening socket's IPv6 scope.
    pub fn ifindex(&self) -> Option<u32> {
        std::fs::read_to_string(format!("/sys/class/net/{}/ifindex", self.iface))
            .ok()?
            .trim()
            .parse()
            .ok()
    }
}

impl Drop for WifiDirectGroup {
    fn drop(&mut self) {
        if !self.iface.is_empty() {
            info!("WifiDirect: removing group {}", self.iface);
            let _ = host_command(&["wpa_cli", "-i", &self.p2p_dev, "p2p_group_remove", &self.iface]).output();
        }
        if self.nm_unmanaged {
            let _ = host_command(&["nmcli", "device", "set", &self.p2p_dev, "managed", "yes"]).output();
        }
    }
}
