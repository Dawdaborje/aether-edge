//! WireGuard peers: check what Aether says, work out the difference, apply it with `wg`.

use std::collections::{HashMap, HashSet};
use std::process::Command;

#[derive(Debug, Clone, PartialEq)]
pub struct Desired {
    pub tunnel_ip: String,
    pub public_key: String,
    pub radius_secret: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Peer {
    pub key: String,
    pub ips: String,
    pub handshake: u64,
}

#[derive(Debug, Default, PartialEq)]
pub struct Plan {
    pub remove: Vec<String>,
    pub set: Vec<(String, String)>,
}

fn key_ok(k: &str) -> bool {
    k.len() == 44 && k.ends_with('=') && k.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
}

/// A router's address: 10.88.x.y, not the network, the server or the broadcast address.
pub fn tunnel_ip_ok(ip: &str, server: &str) -> bool {
    let parts: Vec<&str> = ip.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n <= 255))
        && parts[0] == "10" && parts[1] == "88" && ip != server && ip != "10.88.0.0" && ip != "10.88.255.255"
}

/// One bad entry rejects the whole answer, so a confused Aether never rewires the tunnel.
pub fn validate(list: &[Desired], server: &str) -> Result<(), String> {
    let (mut ips, mut keys) = (HashSet::new(), HashSet::new());
    for d in list {
        if !key_ok(&d.public_key) {
            return Err(format!("{}: not a WireGuard key", d.tunnel_ip));
        }
        if !tunnel_ip_ok(&d.tunnel_ip, server) {
            return Err(format!("{}: not a router address", d.tunnel_ip));
        }
        if d.radius_secret.len() < 16 || !d.radius_secret.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(format!("{}: the RADIUS secret is not letters and digits", d.tunnel_ip));
        }
        if !ips.insert(&d.tunnel_ip) || !keys.insert(&d.public_key) {
            return Err(format!("{}: used twice", d.tunnel_ip));
        }
    }
    Ok(())
}

/// Removals come first, so an address that moves to a new key is free when it is set.
pub fn plan(current: &[Peer], desired: &[Desired]) -> Plan {
    let want: HashMap<&str, String> = desired.iter().map(|d| (d.public_key.as_str(), format!("{}/32", d.tunnel_ip))).collect();
    let mut plan = Plan::default();
    for peer in current {
        if !want.contains_key(peer.key.as_str()) {
            plan.remove.push(peer.key.clone());
        }
    }
    for d in desired {
        let ip = format!("{}/32", d.tunnel_ip);
        if !current.iter().any(|p| p.key == d.public_key && p.ips == ip) {
            plan.set.push((d.public_key.clone(), ip));
        }
    }
    plan
}

/// `wg show <if> dump`: the first line is the interface; each peer line is
/// key, preshared, endpoint, allowed-ips, latest-handshake, rx, tx, keepalive (tab separated).
pub fn parse_dump(text: &str) -> Vec<Peer> {
    text.lines().skip(1).filter_map(|line| {
        let f: Vec<&str> = line.split('\t').collect();
        (f.len() >= 5).then(|| Peer { key: f[0].to_string(), ips: f[3].to_string(), handshake: f[4].parse().unwrap_or(0) })
    }).collect()
}

fn wg(args: &[&str]) -> Result<String, String> {
    let out = Command::new("wg").args(args).output().map_err(|e| format!("cannot run wg: {e}"))?;
    if !out.status.success() {
        return Err(format!("wg {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub fn current(interface: &str) -> Result<Vec<Peer>, String> {
    Ok(parse_dump(&wg(&["show", interface, "dump"])?))
}

pub fn apply(interface: &str, plan: &Plan) -> Result<(), String> {
    for key in &plan.remove {
        wg(&["set", interface, "peer", key, "remove"])?;
    }
    for (key, ip) in &plan.set {
        wg(&["set", interface, "peer", key, "allowed-ips", ip, "persistent-keepalive", "25"])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const K1: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const K2: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";
    const SECRET: &str = "abcdefghijklmnop1234";

    fn d(ip: &str, key: &str) -> Desired {
        Desired { tunnel_ip: ip.into(), public_key: key.into(), radius_secret: SECRET.into() }
    }

    #[test]
    fn addresses() {
        for ok in ["10.88.0.2", "10.88.255.254", "10.88.3.7"] {
            assert!(tunnel_ip_ok(ok, "10.88.0.1"), "{ok}");
        }
        for bad in ["10.88.0.1", "10.88.0.0", "10.88.255.255", "10.89.0.2", "10.88.0.300", "10.88.0", "10.88.0.2.1", "10.88.0.a", "", "10.88.0.2/32"] {
            assert!(!tunnel_ip_ok(bad, "10.88.0.1"), "{bad}");
        }
    }

    #[test]
    fn one_bad_entry_rejects_everything() {
        assert!(validate(&[d("10.88.0.2", K1), d("10.88.0.3", K2)], "10.88.0.1").is_ok());
        assert!(validate(&[], "10.88.0.1").is_ok(), "an empty list is a valid answer");
        for bad in [
            vec![d("10.88.0.2", K1), d("10.88.0.2", K2)],
            vec![d("10.88.0.2", K1), d("10.88.0.3", K1)],
            vec![d("10.88.0.2", K1), d("10.88.0.1", K2)],
            vec![d("10.88.0.2", "short")],
            vec![Desired { radius_secret: "has space and !".into(), ..d("10.88.0.2", K1) }],
        ] {
            assert!(validate(&bad, "10.88.0.1").is_err());
        }
    }

    #[test]
    fn the_plan_adds_changes_and_removes() {
        let current = vec![
            Peer { key: K1.into(), ips: "10.88.0.2/32".into(), handshake: 0 },
            Peer { key: K2.into(), ips: "10.88.0.9/32".into(), handshake: 0 },
        ];
        let plan = plan(&current, &[d("10.88.0.2", K1), d("10.88.0.5", "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=")]);
        assert_eq!(plan.remove, vec![K2.to_string()]);
        assert_eq!(plan.set, vec![("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=".to_string(), "10.88.0.5/32".to_string())]);
        assert_eq!(super::plan(&current, &[d("10.88.0.2", K1), d("10.88.0.9", K2)]), Plan::default(), "nothing to do");
        assert_eq!(super::plan(&current, &[d("10.88.0.7", K1)]).set, vec![(K1.to_string(), "10.88.0.7/32".to_string())], "an address change");
    }

    #[test]
    fn reads_the_dump() {
        let dump = format!("PRIV\tPUB\t51820\toff\n{K1}\t(none)\t1.2.3.4:5\t10.88.0.2/32\t1700000000\t1\t2\t25\n{K2}\t(none)\t(none)\t10.88.0.3/32\t0\t0\t0\t25\n");
        let peers = parse_dump(&dump);
        assert_eq!(peers.len(), 2);
        assert_eq!((peers[0].key.as_str(), peers[0].ips.as_str(), peers[0].handshake), (K1, "10.88.0.2/32", 1700000000));
        assert_eq!(peers[1].handshake, 0);
    }
}
