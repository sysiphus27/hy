//! Darwin system DNS magnet: `networksetup` parsers and argv (no live call on Linux).
//!
//! After utun is up, save the physical NIC's existing DNS servers and set its
//! service DNS to `198.18.0.2` (RFC 2544 benchmark block — never in browser DoH
//! auto-upgrade tables) with a `/32` utun host route so `:53` enters the TUN hijack.
//! Restore original DNS (or `empty` for DHCP / crash-leftover magnet) on Drop.
//! Never target `utun*`.

use crate::direct::is_utun_name;
use crate::error::Error;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};

/// Non-public RFC 2544 magnet address (avoids browser `1.1.1.1` → Cloudflare DoH auto-upgrade).
pub const MAGNET_DNS: &str = "198.18.0.2";
/// Typed IPv4 form of [`MAGNET_DNS`] for Darwin `/32` utun route installation.
pub const MAGNET_DNS_IPV4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

/// Parse `networksetup -listallhardwareports` into Device → Hardware Port.
/// Skips `utun*` devices.
pub fn parse_hardware_ports(stdout: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut port: Option<String> = None;
    for line in stdout.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Hardware Port:") {
            port = Some(rest.trim().to_string());
            continue;
        }
        if let Some(rest) = line.strip_prefix("Device:") {
            let dev = rest.trim().to_string();
            if let Some(p) = port.take() {
                if p.is_empty() || dev.is_empty() || is_utun_name(&dev) {
                    continue;
                }
                out.push((dev, p));
            }
        }
    }
    out
}

/// Hardware Port (networksetup service) for a Device name. Rejects `utun*`.
pub fn service_for_device(ports: &[(String, String)], device: &str) -> Result<String, Error> {
    if is_utun_name(device) {
        return Err(Error::dns(format!(
            "refusing networksetup on utun {device}"
        )));
    }
    ports
        .iter()
        .find(|(dev, _)| dev == device)
        .map(|(_, port)| port.clone())
        .ok_or_else(|| Error::dns(format!("no Hardware Port for Device {device}")))
}

/// `networksetup -getdnsservers <service>`
pub fn get_dnsservers_argv(service: &str) -> Vec<String> {
    vec![
        "networksetup".into(),
        "-getdnsservers".into(),
        service.into(),
    ]
}

/// Parse `networksetup -getdnsservers` stdout into the restore argument list.
///
/// - DHCP ("There aren't any DNS Servers...") or empty → `["empty"]`.
/// - Leftover magnet (`198.18.0.2`) from an earlier SIGKILL/crash → `["empty"]`.
/// - User-configured static DNS IPs → preserved verbatim.
pub fn parse_saved_dnsservers(stdout: &str) -> Vec<String> {
    let mut servers = Vec::new();
    for line in stdout.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t.to_ascii_lowercase().contains("aren't any dns servers") {
            return vec!["empty".into()];
        }
        if t.parse::<IpAddr>().is_ok() && t != MAGNET_DNS {
            servers.push(t.to_string());
        }
    }
    if servers.is_empty() {
        vec!["empty".into()]
    } else {
        servers
    }
}

/// `networksetup -setdnsservers <service> 198.18.0.2`
pub fn set_dnsservers_argv(service: &str) -> Vec<String> {
    vec![
        "networksetup".into(),
        "-setdnsservers".into(),
        service.into(),
        MAGNET_DNS.into(),
    ]
}

/// `networksetup -setdnsservers <service> empty` (DHCP).
pub fn restore_dnsservers_argv(service: &str) -> Vec<String> {
    restore_dnsservers_with_argv(service, &["empty".to_string()])
}

/// `networksetup -setdnsservers <service> <saved...>` (static IPs or `empty`).
pub fn restore_dnsservers_with_argv(service: &str, saved: &[String]) -> Vec<String> {
    let mut argv = vec![
        "networksetup".into(),
        "-setdnsservers".into(),
        service.into(),
    ];
    if saved.is_empty() {
        argv.push("empty".into());
    } else {
        argv.extend(saved.iter().cloned());
    }
    argv
}

/// Restores the service DNS to its saved state (or DHCP `empty`) on Drop.
pub struct DarwinDnsRestore {
    service: String,
    saved: Vec<String>,
    done: AtomicBool,
}

impl DarwinDnsRestore {
    pub fn new(service: String) -> Self {
        Self::with_saved(service, vec!["empty".into()])
    }

    pub fn with_saved(service: String, saved: Vec<String>) -> Self {
        let saved = if saved.is_empty() {
            vec!["empty".into()]
        } else {
            saved
        };
        Self {
            service,
            saved,
            done: AtomicBool::new(false),
        }
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    pub fn saved(&self) -> &[String] {
        &self.saved
    }

    pub fn restore(&self) {
        if self.done.swap(true, Ordering::SeqCst) {
            return;
        }
        #[cfg(target_os = "macos")]
        {
            let argv = restore_dnsservers_with_argv(&self.service, &self.saved);
            if let Err(e) = run_networksetup(&argv) {
                tracing::error!(error = %e, service = %self.service, "restore Darwin DNS failed");
            }
        }
    }
}

impl Drop for DarwinDnsRestore {
    fn drop(&mut self) {
        self.restore();
    }
}

/// Map Device → Hardware Port and set magnet DNS. Caller must not pass `utun*`.
#[cfg(target_os = "macos")]
pub fn hijack_system_dns(device: &str) -> Result<DarwinDnsRestore, Error> {
    if is_utun_name(device) {
        return Err(Error::dns(format!(
            "refusing networksetup on utun {device}"
        )));
    }
    let out = std::process::Command::new("networksetup")
        .arg("-listallhardwareports")
        .output()
        .map_err(|e| Error::dns(format!("networksetup -listallhardwareports: {e}")))?;
    if !out.status.success() {
        return Err(Error::dns(format!(
            "networksetup -listallhardwareports failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    let ports = parse_hardware_ports(&String::from_utf8_lossy(&out.stdout));
    let service = service_for_device(&ports, device)?;
    let saved = query_saved_dnsservers(&service);
    let argv = set_dnsservers_argv(&service);
    run_networksetup(&argv)?;
    tracing::info!(
        device,
        service = %service,
        dns = MAGNET_DNS,
        restore = %saved.join(","),
        "darwin system DNS magnet"
    );
    Ok(DarwinDnsRestore::with_saved(service, saved))
}

#[cfg(target_os = "macos")]
fn query_saved_dnsservers(service: &str) -> Vec<String> {
    let get_argv = get_dnsservers_argv(service);
    match std::process::Command::new(&get_argv[0])
        .args(&get_argv[1..])
        .output()
    {
        Ok(out) if out.status.success() => {
            parse_saved_dnsservers(&String::from_utf8_lossy(&out.stdout))
        }
        _ => vec!["empty".into()],
    }
}

#[cfg(target_os = "macos")]
fn run_networksetup(argv: &[String]) -> Result<(), Error> {
    if argv.is_empty() {
        return Err(Error::dns("empty networksetup argv"));
    }
    let out = std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .output()
        .map_err(|e| Error::dns(format!("networksetup: {e}")))?;
    if !out.status.success() {
        return Err(Error::dns(format!(
            "{} failed: {}",
            argv.join(" "),
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\n\
Hardware Port: Ethernet\n\
Device: en0\n\
Ethernet Address: 00:11:22:33:44:55\n\
\n\
Hardware Port: Wi-Fi\n\
Device: en1\n\
Ethernet Address: aa:bb:cc:dd:ee:ff\n\
\n\
Hardware Port: iPhone USB\n\
Device: en6\n\
Ethernet Address: bb:bb:bb:bb:bb:bb\n\
\n\
Hardware Port: utun leftover\n\
Device: utun2\n\
Ethernet Address: N/A\n\
\n\
VLAN Configurations\n\
===================\n\
";

    #[test]
    fn parse_listallhardwareports_device_to_hardware_port() {
        let ports = parse_hardware_ports(FIXTURE);
        assert_eq!(
            ports,
            vec![
                ("en0".into(), "Ethernet".into()),
                ("en1".into(), "Wi-Fi".into()),
                ("en6".into(), "iPhone USB".into()),
            ]
        );
        assert!(
            !ports.iter().any(|(d, _)| is_utun_name(d)),
            "utun must not appear"
        );
        assert_eq!(service_for_device(&ports, "en1").unwrap(), "Wi-Fi");
        assert_eq!(service_for_device(&ports, "en0").unwrap(), "Ethernet");
        let e = service_for_device(&ports, "utun0").unwrap_err();
        assert!(e.to_string().contains("utun"), "{e}");
        let e = service_for_device(&ports, "en99").unwrap_err();
        assert!(e.to_string().contains("en99"), "{e}");
    }

    #[test]
    fn set_and_restore_dnsservers_argv() {
        let set = set_dnsservers_argv("Wi-Fi");
        assert_eq!(set, ["networksetup", "-setdnsservers", "Wi-Fi", "198.18.0.2"]);
        assert!(!set.iter().any(|a| a.contains("8.8.8.8") || a.contains("1.1.1.1")));
        let restore = restore_dnsservers_argv("Wi-Fi");
        assert_eq!(
            restore,
            ["networksetup", "-setdnsservers", "Wi-Fi", "empty"]
        );
        assert_eq!(restore.last().map(String::as_str), Some("empty"));
        let set_eth = set_dnsservers_argv("Ethernet");
        assert_eq!(set_eth[2], "Ethernet");
        assert_eq!(set_eth[3], MAGNET_DNS);
        assert_eq!(MAGNET_DNS_IPV4.to_string(), MAGNET_DNS);
    }

    #[test]
    fn parse_saved_dns_preserves_static_and_heals_magnet_or_dhcp() {
        assert_eq!(
            parse_saved_dnsservers("There aren't any DNS Servers set on Wi-Fi.\n"),
            vec!["empty".to_string()]
        );
        assert_eq!(
            parse_saved_dnsservers("198.18.0.2\n"),
            vec!["empty".to_string()],
            "crash-leftover magnet must self-heal to DHCP empty"
        );
        assert_eq!(
            parse_saved_dnsservers("223.5.5.5\n119.29.29.29\n"),
            vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()]
        );
        let argv = restore_dnsservers_with_argv(
            "Wi-Fi",
            &["223.5.5.5".to_string(), "119.29.29.29".to_string()],
        );
        assert_eq!(
            argv,
            ["networksetup", "-setdnsservers", "Wi-Fi", "223.5.5.5", "119.29.29.29"]
        );
    }
}
