//! The server's own side of the router tunnel and the firewall around it, made with `ip`, `wg` and `nft`.
//! Safe to run again: peers and guests already there are kept. It stays up when the program stops, so a restart cuts nobody off.

use crate::config::{Config, AETHER_NET, AETHER_TUNNEL};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

fn run(program: &str, args: &[&str], input: &str) -> Result<String, String> {
    let failed = |e: std::io::Error| format!("cannot run {program}: {e}");
    let mut child = Command::new(program).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(failed)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes()).map_err(failed)?;
    }
    let out = child.wait_with_output().map_err(failed)?;
    if !out.status.success() {
        return Err(format!("{program} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Routers are not trusted: they reach RADIUS and nothing else. And nothing for Aether's private network may leave by any
/// other way than its tunnel, or hook secrets would cross the internet in plain text while that tunnel is down.
fn rules(c: &Config) -> String {
    let (wg, ip, auth, acct) = (&c.wg_interface, &c.listen_ip, c.auth_port, c.acct_port);
    let [a, b, d] = AETHER_NET;
    format!(r#"table inet netops {{}}
delete table inet netops
table inet netops {{
  chain input {{
    type filter hook input priority -10; policy accept;
    iifname "{wg}" ip daddr {ip} udp dport {{ {auth}, {acct} }} accept
    iifname "{wg}" ct state established,related accept
    iifname "{wg}" drop
  }}
  chain forward {{
    type filter hook forward priority -10; policy accept;
    iifname "{wg}" drop
    oifname "{wg}" drop
  }}
  chain output {{
    type filter hook output priority -10; policy accept;
    ip daddr {a}.{b}.{d}.0/24 oifname != {{ "{AETHER_TUNNEL}", "lo" }} drop
  }}
}}
"#)
}

/// The firewall first, so the tunnel is never open without it. Gives the server's public key, which routers need.
pub fn up(c: &Config, key_file: &str, port: u16) -> Result<String, String> {
    let wg = c.wg_interface.as_str();
    let mode = std::fs::metadata(key_file).map_err(|e| format!("{key_file}: {e} (make one with: wg genkey)"))?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(format!("{key_file} must not be readable by others (chmod 600)"));
    }
    run("nft", &["-f", "-"], &rules(c))?;
    if run("ip", &["link", "show", "dev", wg], "").is_err() {
        run("ip", &["link", "add", "dev", wg, "type", "wireguard"], "")?;
    }
    run("wg", &["set", wg, "listen-port", &port.to_string(), "private-key", key_file], "")?;
    run("ip", &["address", "replace", &format!("{}/16", c.listen_ip), "dev", wg], "")?;
    run("ip", &["link", "set", "up", "dev", wg], "")?;
    run("wg", &["show", wg, "public-key"], "")
}

pub fn down(c: &Config) -> Result<(), String> {
    run("ip", &["link", "delete", "dev", &c.wg_interface], "")?;
    run("nft", &["delete", "table", "inet", "netops"], "").map(|_| ())
}

fn is_root() -> Result<bool, String> {
    Ok(std::fs::metadata("/proc/self").map_err(|e| format!("/proc/self: {e}"))?.uid() == 0)
}

/// Whether `/proc/self/status` says this process may change networks (CAP_NET_ADMIN, bit 12).
fn may_change_networks(status: &str) -> bool {
    status.lines().find_map(|l| l.strip_prefix("CapEff:")).and_then(|v| u64::from_str_radix(v.trim(), 16).ok()).is_some_and(|caps| caps & (1 << 12) != 0)
}

/// Without the right to change networks, start again through sudo, which asks for the password.
pub fn raise() -> Result<(), String> {
    let status = std::fs::read_to_string("/proc/self/status").map_err(|e| format!("/proc/self/status: {e}"))?;
    if may_change_networks(&status) || is_root()? {
        return Ok(());
    }
    let own = std::env::current_exe().map_err(|e| format!("cannot find this program: {e}"))?;
    let e = Command::new("sudo").arg("--").arg(own).args(std::env::args_os().skip(1)).exec();
    Err(format!("cannot run sudo: {e}"))
}

/// Makes the server's private key when there is none. True: it is new. One already there is never touched.
pub fn make_key(file: &str) -> Result<bool, String> {
    if std::path::Path::new(file).exists() {
        return Ok(false);
    }
    let key = run("wg", &["genkey"], "")?;
    let mut out = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(file).map_err(|e| format!("{file}: {e}"))?;
    writeln!(out, "{key}").map_err(|e| format!("{file}: {e}"))?;
    Ok(true)
}

/// Started with sudo: go on as the person who typed it, with one right more than usual, changing networks.
pub fn drop_root() -> Result<(), String> {
    let id = |name: &str| std::env::var(name).ok().filter(|v| v != "0" && v.parse::<u32>().is_ok());
    let (true, Some(user), Some(group)) = (is_root()?, id("SUDO_UID"), id("SUDO_GID")) else { return Ok(()) };
    let own = std::env::current_exe().map_err(|e| format!("cannot find this program: {e}"))?;
    let e = Command::new("setpriv").args(["--reuid", &user, "--regid", &group, "--init-groups", "--inh-caps=+net_admin", "--ambient-caps=+net_admin", "--"])
        .arg(own).args(std::env::args_os().skip(1)).exec();
    Err(format!("cannot run setpriv: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_right_to_change_networks_is_read() {
        assert!(may_change_networks("Name:\tx\nCapEff:\t0000000000001000\n"));
        assert!(!may_change_networks("CapPrm:\t0000000000001000\nCapEff:\t0000000000000000\n"));
        assert!(!may_change_networks(""));
    }

    #[test]
    fn the_firewall_follows_the_settings() {
        let mut c = Config::server_defaults().unwrap();
        c.auth_port = 11812;
        let text = rules(&c);
        assert!(text.contains(r#"iifname "wg-netops" ip daddr 10.88.0.1 udp dport { 11812, 1813 } accept"#));
        assert!(text.contains(r#"ip daddr 10.87.0.0/24 oifname != { "wg-aether", "lo" } drop"#));
    }
}
