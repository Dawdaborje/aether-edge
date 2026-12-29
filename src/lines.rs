//! The internet lines of a router and what gets lost on them, and on the way to each device. The router does the measuring.

use crate::routeros::{number, seconds, Api, Probe, Row};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Two addresses that answer from everywhere. One of them having a bad day must not look like a bad line.
const TARGETS: [&str; 2] = ["1.1.1.1", "8.8.8.8"];
const PINGS: usize = 12;
/// A MikroTik counts an answer as lost when it comes after the next ping has left, so this is also how long an answer may take.
/// Far lines need 200 ms on a good day; at half a second guests notice.
const LINE_PACE: &str = "=interval=500ms";
/// Phones save power and answer late.
const DEVICE_PACE: &str = "=interval=200ms";
const DEVICE_PINGS: usize = 10;
/// Devices take turns when a round is too short for all of them.
const DEVICE_TIME: Duration = Duration::from_secs(30);
const REGISTER: &str = "whois.cymru.com:43";

/// Who owns a line, by router and interface: the gateway it had, the name, and when that was asked.
pub type Providers = HashMap<(IpAddr, String), (String, Option<String>, Instant)>;

fn on(row: &Row, key: &str) -> bool {
    row.get(key).is_some_and(|v| v == "true")
}

/// `62ms377us` in milliseconds.
fn millis(text: &str) -> Option<f64> {
    let (mut total, mut digits, mut rest) = (0.0, String::new(), text);
    while let Some(c) = rest.chars().next() {
        if c.is_ascii_digit() {
            digits.push(c);
            rest = &rest[1..];
            continue;
        }
        let (unit, scale) = [("ms", 1.0), ("us", 0.001), ("s", 1000.0)].into_iter().find(|(u, _)| rest.starts_with(u))?;
        total += std::mem::take(&mut digits).parse::<f64>().ok()? * scale;
        rest = &rest[unit.len()..];
    }
    digits.is_empty().then_some(total)
}

/// How many of `count` were answered, and how fast on average. A line that is not there answers none.
fn ping<S: Read + Write>(api: &mut Api<S>, address: &str, interface: Option<&str>, count: usize, more: &[&str]) -> (usize, Option<f64>) {
    let (address, count_word) = (format!("=address={address}"), format!("=count={count}"));
    let interface = interface.map(|i| format!("=interface={i}"));
    let mut words = vec!["/ping", &address, &count_word];
    words.extend(interface.as_deref());
    words.extend(more);
    let rows = api.call(&words).unwrap_or_default();
    let last = rows.iter().rev().find(|r| r.contains_key("received"));
    let got = last.and_then(|r| number(r, "received")).unwrap_or(0.0).max(0.0) as usize;
    (got.min(count), last.and_then(|r| millis(r.get("avg-rtt")?)).filter(|_| got > 0))
}

fn is_public(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || ip.is_multicast() || ip.is_documentation() || a == 0 || a >= 240 || (a == 100 && (64..128).contains(&b)))
}

/// Hears the pings that reach this server. A router pings it through one line at a time, each time with another size, and the
/// address that ping comes from is the line's own, given out by its provider.
#[derive(Clone, Default)]
pub struct Ear {
    heard: Arc<Mutex<HashMap<usize, Ipv4Addr>>>,
    next: Arc<AtomicUsize>,
}

/// The size of a ping, out of a whole IPv4 packet; nothing for any other packet.
fn ping_size(packet: &[u8]) -> Option<usize> {
    let header = (packet.first()? & 0x0f) as usize * 4;
    (*packet.get(header)? == 8).then_some(packet.len())
}

const SIZES: std::ops::Range<usize> = 300..1300;

impl Ear {
    /// Needs the right to open a raw socket (`CAP_NET_RAW`). Without it lines are measured all the same, but have no provider's name.
    pub fn open() -> Ear {
        let ear = Ear::default();
        let socket = match socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::RAW, Some(socket2::Protocol::ICMPV4)) {
            Ok(s) => UdpSocket::from(s),
            Err(e) => {
                eprintln!("aether-edge: cannot hear pings, so internet lines get no provider name: {e}");
                return ear;
            }
        };
        let heard = ear.heard.clone();
        std::thread::spawn(move || {
            let mut packet = [0u8; 2048];
            loop {
                let Ok((n, SocketAddr::V4(from))) = socket.recv_from(&mut packet) else { continue };
                if let Some(size) = ping_size(&packet[..n]).filter(|s| SIZES.contains(s)) {
                    heard.lock().unwrap_or_else(|e| e.into_inner()).insert(size, *from.ip());
                }
            }
        });
        ear
    }

    /// The public address of a line, seen from here.
    fn address<S: Read + Write>(&self, api: &mut Api<S>, server: &str, interface: &str) -> Option<Ipv4Addr> {
        let size = SIZES.start + self.next.fetch_add(1, Ordering::Relaxed) % SIZES.len();
        self.heard.lock().unwrap_or_else(|e| e.into_inner()).remove(&size);
        ping(api, server, Some(interface), 5, &["=interval=200ms", &format!("=size={size}")]);
        self.heard.lock().unwrap_or_else(|e| e.into_inner()).remove(&size).filter(|ip| is_public(*ip))
    }
}

/// Where the router's tunnel to us goes.
fn this_server<S: Read + Write>(api: &mut Api<S>) -> Option<String> {
    let peers = api.call(&["/interface/wireguard/peers/print"]).ok()?;
    let ours = peers.iter().find(|p| p.get("allowed-address").is_some_and(|a| a.split(',').any(|a| a.starts_with("10.88."))))?;
    ["current-endpoint-address", "endpoint-address"].iter().find_map(|k| ours.get(*k).filter(|a| !a.is_empty()).cloned())
}

/// The name people know, out of `25250 | 212.60.70.221 | … | Gamtel Co. - Gamtel Co., GM`.
fn name_in(answer: &str) -> Option<String> {
    let line = answer.lines().rfind(|l| l.matches('|').count() >= 6)?;
    let mut fields = line.split('|').map(str::trim);
    let number = fields.next()?;
    if number.parse::<u32>().is_err() {
        return None;
    }
    let owner = fields.next_back()?;
    let owner = owner.rsplit_once(", ").filter(|(_, land)| land.len() == 2).map_or(owner, |(name, _)| name);
    // Few people know the full name of a company when it is long: `SPACEX-STARLINK - Space Exploration Technologies Corporation`.
    let (short, full) = owner.split_once(" - ").unwrap_or((owner, owner));
    let short = short.replace('-', " ");
    let mut name = if full.split_whitespace().count() > 3 { short.trim() } else { full.trim() };
    // The kind of company says nothing: `QCell Limited` is QCell.
    while let Some((start, last)) = name.rsplit_once([' ', '-']) {
        if !["co", "ltd", "limited", "llc", "inc", "plc", "sa", "sarl", "as", "company", "asn"].contains(&last.trim_end_matches('.').to_lowercase().as_str()) {
            break;
        }
        name = start.trim_end_matches([' ', ',']);
    }
    let name: String = name.chars().filter(|c| !c.is_control()).take(60).collect();
    (!name.is_empty()).then_some(name)
}

/// Asks the public register of internet addresses whose this is. It learns one address of a line and nothing else.
fn owner(ip: Ipv4Addr) -> Option<String> {
    let wait = Duration::from_secs(5);
    let at: SocketAddr = REGISTER.to_socket_addrs().ok()?.next()?;
    let mut stream = TcpStream::connect_timeout(&at, wait).ok()?;
    stream.set_read_timeout(Some(wait)).ok()?;
    stream.set_write_timeout(Some(wait)).ok()?;
    stream.write_all(format!(" -v {ip}\r\n").as_bytes()).ok()?;
    let mut answer = vec![];
    stream.take(8192).read_to_end(&mut answer).ok()?;
    name_in(&String::from_utf8_lossy(&answer))
}

/// Every name in use, and each interface that rides on others: a bond on its cables, a PPPoE or VLAN on its port.
struct Wiring {
    running: HashMap<String, bool>,
    under: HashMap<String, Vec<String>>,
}

impl Wiring {
    /// The sockets a line is plugged into: only those with a live cable, or all of them when none has one.
    fn sockets(&self, interface: &str) -> Vec<String> {
        let mut found = vec![interface.to_string()];
        for _ in 0..4 {
            found = found.into_iter().flat_map(|i| self.under.get(&i).cloned().unwrap_or_else(|| vec![i])).collect();
        }
        let live: Vec<String> = found.iter().filter(|i| self.running.get(*i) == Some(&true)).cloned().collect();
        if live.is_empty() { found } else { live }
    }
}

fn wiring<S: Read + Write>(api: &mut Api<S>) -> Result<Wiring, String> {
    let rows = api.call(&["/interface/print"])?;
    let running = rows.iter().filter(|r| !on(r, "disabled") && r.get("type").is_none_or(|t| t != "wg" && t != "loopback"))
        .filter_map(|r| Some((r.get("name")?.clone(), on(r, "running")))).collect();
    let mut under = HashMap::new();
    for (menu, key) in [("bonding", "slaves"), ("pppoe-client", "interface"), ("vlan", "interface")] {
        for r in api.call(&[&format!("/interface/{menu}/print")]).unwrap_or_default() {
            if let (Some(name), Some(on)) = (r.get("name"), r.get(key)) {
                under.insert(name.clone(), on.split(',').filter(|i| !i.is_empty() && *i != name).map(str::to_string).collect());
            }
        }
    }
    Ok(Wiring { running, under })
}

/// The interface and gateway of every way to the internet, also of one that waits as a backup.
fn ways_out(routes: &[Row], wiring: &Wiring) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = vec![];
    for r in routes.iter().filter(|r| !on(r, "disabled")) {
        let gateway = r.get("immediate-gw").filter(|g| !g.is_empty()).or_else(|| r.get("gateway")).map_or("", String::as_str);
        for g in gateway.split(',') {
            let interface = g.rsplit('%').next().unwrap_or(g);
            if wiring.running.contains_key(interface) && !out.iter().any(|(i, _)| i == interface) {
                out.push((interface.to_string(), g.to_string()));
            }
        }
    }
    out.truncate(8);
    out
}

/// Each line: who provides it, where it is plugged in, and how much of what was sent through it was answered.
pub fn lines<S: Read + Write>(api: &mut Api<S>, router: IpAddr, ear: &Ear, known: &mut Providers) -> Result<Value, String> {
    let wiring = wiring(api)?;
    let ways = ways_out(&api.call(&["/ip/route/print", "?dst-address=0.0.0.0/0"])?, &wiring);
    let server = this_server(api);
    let mut out = vec![];
    for (interface, gateway) in ways {
        let answers: Vec<_> = TARGETS.iter().map(|t| ping(api, t, Some(&interface), PINGS, &[LINE_PACE])).collect();
        let times: Vec<f64> = answers.iter().filter_map(|a| a.1).collect();
        let key = (router, interface.clone());
        let old = known.get(&key).filter(|(g, ..)| *g == gateway).cloned();
        // Asked again now and then: a shop may change provider and keep the same cable.
        let age = if old.as_ref().is_some_and(|o| o.1.is_some()) { 3600 } else { 300 };
        if !times.is_empty() && old.as_ref().is_none_or(|(_, _, at)| at.elapsed().as_secs() >= age) {
            let name = server.as_deref().and_then(|s| ear.address(api, s, &interface)).and_then(owner).or_else(|| old.and_then(|o| o.1));
            known.insert(key.clone(), (gateway, name, Instant::now()));
        }
        out.push(json!({
            "interface": interface, "ports": wiring.sockets(&interface), "provider": known.get(&key).and_then(|k| k.1.clone()),
            "sent": PINGS, "got": answers.iter().map(|a| a.0).collect::<Vec<_>>(),
            "ms": times.iter().copied().reduce(f64::min),
        }));
    }
    let mut names: Vec<&String> = wiring.running.keys().collect();
    names.sort();
    names.truncate(200);
    Ok(json!({ "lines": out, "interfaces": names }))
}

/// What is lost on the way to the owner's boxes and to the phones in use. A phone that sleeps answers nobody, so only
/// those that moved data in the last seconds are asked. `turn` lets everyone have one on a busy site.
pub fn devices<S: Read + Write>(api: &mut Api<S>, probes: &[Probe], turn: usize) -> Vec<Value> {
    let started = Instant::now();
    let arp = api.call(&["/ip/arp/print"]).unwrap_or_default();
    let hosts = api.call(&["/interface/bridge/host/print"]).unwrap_or_default();
    let is = |r: &Row, mac: &str| r.get("mac-address").is_some_and(|m| m.eq_ignore_ascii_case(mac));
    let mut asked: Vec<(String, String, bool)> = probes.iter().filter(|p| !p.mac.is_empty()).take(64)
        .filter_map(|p| Some((p.mac.to_uppercase(), arp.iter().find(|a| is(a, &p.mac))?.get("address")?.clone(), true))).collect();
    let busy = |g: &Row| g.get("idle-time").and_then(|t| seconds(t)).is_some_and(|s| s < 10);
    let mut phones: Vec<(String, String, bool)> = api.call(&["/ip/hotspot/active/print"]).unwrap_or_default().iter().filter(|g| busy(g))
        .filter_map(|g| Some((g.get("mac-address")?.to_uppercase(), g.get("address")?.clone(), false)))
        .filter(|(mac, ..)| !asked.iter().any(|(m, ..)| m == mac)).collect();
    phones.sort();
    asked.extend(phones);
    if !asked.is_empty() {
        let start = turn.wrapping_mul(10) % asked.len();
        asked.rotate_left(start);
    }
    let mut out = vec![];
    for (mac, address, ours) in asked {
        if started.elapsed() >= DEVICE_TIME {
            break;
        }
        let (mut got, ms) = ping(api, &address, None, DEVICE_PINGS, &[DEVICE_PACE]);
        // A home router on its Internet port drops pings, but must still say which MAC address it has.
        if let Some(port) = arp.iter().find(|a| ours && got == 0 && a.get("address") == Some(&address)).and_then(|a| a.get("interface")) {
            got = ping(api, &address, Some(port), DEVICE_PINGS, &[DEVICE_PACE, "=arp-ping=yes"]).0;
        }
        let port = hosts.iter().find(|h| is(h, &mac)).and_then(|h| h.get("on-interface").or_else(|| h.get("interface")));
        out.push(json!({ "mac": mac, "ours": ours, "sent": DEVICE_PINGS, "got": got, "ms": ms, "port": port }));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(pairs: &[(&str, &str)]) -> Row {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn the_register_gives_the_name_people_know() {
        let said = |owner: &str| name_in(&format!("AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name\n25250   | 212.60.70.221    | 212.60.70.0/24      | GM | afrinic  | 1998-06-12 | {owner}\n"));
        assert_eq!(said("Gamtel Co. - Gamtel Co., GM").as_deref(), Some("Gamtel"));
        assert_eq!(said("QCell Limited - QCell Limited, GM").as_deref(), Some("QCell"));
        assert_eq!(said("AFRICELL-AS, GM").as_deref(), Some("AFRICELL"));
        assert_eq!(said("SONATEL-AS - Societe Nationale des Telecommunications, SN").as_deref(), Some("SONATEL"));
        assert_eq!(said("SPACEX-STARLINK - Space Exploration Technologies Corporation, US").as_deref(), Some("SPACEX STARLINK"));
        assert_eq!(name_in("NA | 10.0.0.1 | NA | | other | | NA\n"), None);
        assert_eq!(name_in("Error: too many"), None);
    }

    #[test]
    fn only_addresses_on_the_internet_count() {
        for (ip, public) in [("212.60.70.221", true), ("172.16.2.59", false), ("100.64.0.1", false), ("100.128.0.1", true), ("192.168.100.1", false), ("0.0.0.0", false)] {
            assert_eq!(is_public(ip.parse().unwrap()), public, "{ip}");
        }
    }

    #[test]
    fn a_ping_is_told_from_other_packets() {
        let mut packet = vec![0x45u8];
        packet.resize(20, 0);
        packet.push(8);
        packet.resize(701, 0);
        assert_eq!(ping_size(&packet), Some(701));
        packet[20] = 0;
        assert_eq!(ping_size(&packet), None, "an answer is not a question");
        assert_eq!(ping_size(&[0x45]), None);
        assert_eq!(ping_size(&[]), None);
    }

    #[test]
    fn answer_times_are_read() {
        assert_eq!(millis("62ms377us"), Some(62.377));
        assert_eq!(millis("1s20ms"), Some(1020.0));
        assert_eq!(millis("250us"), Some(0.25));
        assert_eq!(millis("fast"), None);
    }

    #[test]
    fn a_line_is_named_by_its_live_sockets() {
        let w = Wiring {
            running: [("bond1", true), ("ether1", false), ("ether2", true), ("pppoe1", false), ("ether4", false)].map(|(n, r)| (n.to_string(), r)).into(),
            under: HashMap::from([("bond1".into(), vec!["ether1".into(), "ether2".into()]), ("pppoe1".into(), vec!["vlan7".into()]), ("vlan7".into(), vec!["ether4".into()])]),
        };
        assert_eq!(w.sockets("bond1"), ["ether2"], "the empty socket of a bond is not the one to look at");
        assert_eq!(w.sockets("pppoe1"), ["ether4"]);
        let routes = [
            row(&[("immediate-gw", "192.168.100.1%bond1"), ("gateway", "192.168.100.1")]), row(&[("gateway", "pppoe1")]),
            row(&[("immediate-gw", "192.168.100.1%bond1")]), row(&[("gateway", "10.88.0.1%wg-aether")]), row(&[("gateway", "ether2"), ("disabled", "true")]),
        ];
        assert_eq!(ways_out(&routes, &w).iter().map(|(i, _)| i.as_str()).collect::<Vec<_>>(), ["bond1", "pppoe1"]);
    }
}
