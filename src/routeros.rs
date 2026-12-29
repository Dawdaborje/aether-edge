//! Reads a MikroTik through the RouterOS API (port 8728), inside the WireGuard tunnel, as a user that may only read.
//! A router's answers are not trusted: every length and count has a limit.

use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

pub const API_PORT: u16 = 8728;
pub const READ_USER: &str = "halcyon-read";
pub const CHANGE_USER: &str = "halcyon-change";
const UNDO: &str = "halcyon-undo";
const MAX_WORD: usize = 64 * 1024;
const MAX_WORDS: usize = 200;
const MAX_ROWS: usize = 2000;

pub type Row = HashMap<String, String>;

pub struct Api<S> {
    stream: S,
}

fn length(n: usize) -> Vec<u8> {
    let n = n as u32;
    match n {
        0..=0x7f => vec![n as u8],
        0x80..=0x3fff => (n as u16 | 0x8000).to_be_bytes().to_vec(),
        0x4000..=0x1f_ffff => (n | 0x00c0_0000).to_be_bytes()[1..].to_vec(),
        0x20_0000..=0x0fff_ffff => (n | 0xe000_0000).to_be_bytes().to_vec(),
        _ => [&[0xf0][..], &n.to_be_bytes()].concat(),
    }
}

impl Api<TcpStream> {
    pub fn login(router: IpAddr, user: &str, password: &str) -> Result<Api<TcpStream>, String> {
        let wait = Duration::from_secs(5);
        let stream = TcpStream::connect_timeout(&SocketAddr::new(router, API_PORT), wait).map_err(|e| format!("{router}: {e}"))?;
        // The router itself waits 9 s for a device that does not answer SNMP. Giving up sooner would take that late answer for the next one.
        stream.set_read_timeout(Some(Duration::from_secs(12))).map_err(|e| e.to_string())?;
        stream.set_write_timeout(Some(wait)).map_err(|e| e.to_string())?;
        let mut api = Api { stream };
        api.call(&["/login", &format!("=name={user}"), &format!("=password={password}")])
            .map_err(|_| format!("{router}: the login of {user} was refused; run the setup script again"))?;
        Ok(api)
    }
}

impl<S: Read + Write> Api<S> {
    fn byte(&mut self) -> Result<u32, String> {
        let mut b = [0u8; 1];
        self.stream.read_exact(&mut b).map_err(|e| e.to_string())?;
        Ok(b[0] as u32)
    }

    fn word(&mut self) -> Result<String, String> {
        let first = self.byte()?;
        let (mut n, more) = match first {
            0..=0x7f => (first, 0),
            0x80..=0xbf => (first & 0x3f, 1),
            0xc0..=0xdf => (first & 0x1f, 2),
            0xe0..=0xef => (first & 0x0f, 3),
            0xf0 => (0, 4),
            _ => return Err("not a RouterOS answer".into()),
        };
        for _ in 0..more {
            n = (n << 8) | self.byte()?;
        }
        if n as usize > MAX_WORD {
            return Err("the router sent a word that is too long".into());
        }
        let mut word = vec![0u8; n as usize];
        self.stream.read_exact(&mut word).map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&word).into_owned())
    }

    fn sentence(&mut self) -> Result<Vec<String>, String> {
        let mut words = vec![];
        loop {
            let word = self.word()?;
            if word.is_empty() {
                return Ok(words);
            }
            if words.len() >= MAX_WORDS {
                return Err("the router sent a sentence that is too long".into());
            }
            words.push(word);
        }
    }

    /// One command. The connection stays usable after a command the router refuses.
    pub fn call(&mut self, words: &[&str]) -> Result<Vec<Row>, String> {
        let mut out = vec![];
        for w in words {
            out.extend(length(w.len()));
            out.extend(w.as_bytes());
        }
        out.push(0);
        self.stream.write_all(&out).map_err(|e| e.to_string())?;

        let (mut rows, mut refused) = (vec![], None);
        // Sentences are counted, not only rows, so a router cannot keep this loop busy for ever.
        for _ in 0..MAX_ROWS + 10 {
            let sentence = self.sentence()?;
            let fields = || -> Row {
                sentence.iter().skip(1).filter_map(|w| w.strip_prefix('=')?.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect()
            };
            match sentence.first().map(String::as_str) {
                Some("!re") => rows.push(fields()),
                Some("!done") => return refused.map_or(Ok(rows), Err),
                Some("!trap") => refused = Some(fields().remove("message").unwrap_or_else(|| "refused".into())),
                Some("!fatal") => return Err("the router closed the connection".into()),
                _ => {}
            }
        }
        Err("the router sent too many rows".into())
    }
}

pub fn number(row: &Row, key: &str) -> Option<f64> {
    row.get(key)?.trim().parse().ok()
}

/// RouterOS writes a time as `1w2d3h4m5s`.
pub fn seconds(text: &str) -> Option<u64> {
    let (mut total, mut digits) = (0u64, String::new());
    for c in text.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let n: u64 = std::mem::take(&mut digits).parse().ok()?;
        total = total.checked_add(n.checked_mul(match c { 'w' => 604_800, 'd' => 86_400, 'h' => 3600, 'm' => 60, 's' => 1, _ => return None })?)?;
    }
    digits.is_empty().then_some(total)
}

/// Everything NetOps shows about a router. What this router does not have is left out.
pub fn health<S: Read + Write>(api: &mut Api<S>) -> Result<Value, String> {
    let resource = api.call(&["/system/resource/print"])?.into_iter().next().ok_or("no answer about the system")?;
    let mut out = Map::new();
    let mut put = |key: &str, value: Option<f64>| {
        if let Some(v) = value.filter(|v| v.is_finite()) {
            out.insert(key.into(), json!(v));
        }
    };
    let used = |total: &str, free: &str| Some(100.0 * (1.0 - number(&resource, free)? / number(&resource, total).filter(|t| *t > 0.0)?));
    put("cpu", number(&resource, "cpu-load"));
    put("memory", used("total-memory", "free-memory"));
    put("disk", used("total-hdd-space", "free-hdd-space"));
    // The amounts behind the percentages: bytes, cores and MHz.
    for (key, name) in [("memory_total", "total-memory"), ("memory_free", "free-memory"), ("disk_total", "total-hdd-space"), ("disk_free", "free-hdd-space"),
                        ("cpu_count", "cpu-count"), ("cpu_mhz", "cpu-frequency")] {
        put(key, number(&resource, name));
    }
    put("uptime", resource.get("uptime").and_then(|t| seconds(t)).map(|s| s as f64));

    // Version 7 answers a row per sensor; a router without sensors refuses or answers nothing.
    let sensors = api.call(&["/system/health/print"]).unwrap_or_default();
    let sensor = |name: &str| sensors.iter().find(|r| r.get("name").is_some_and(|n| n == name)).and_then(|r| number(r, "value"));
    put("temperature", sensor("cpu-temperature").or_else(|| sensor("temperature")).or_else(|| sensor("board-temperature1")));

    // PoE-out per port, where the board gives power. A board without PoE answers nothing, so `poe` stays null.
    let poe = api.call(&["/interface/ethernet/poe/print"]).unwrap_or_default();
    let poe_of = |name: &str| poe.iter().find(|p| p.get("name").map(String::as_str) == Some(name)).and_then(|p| p.get("poe-out")).cloned();
    let iface_rows = api.call(&["/interface/print"])?;
    let ports: Vec<Value> = iface_rows.iter()
        .filter(|r| !matches!(r.get("type").map(String::as_str), Some("loopback" | "wg")))
        .take(64)
        .filter_map(|r| {
            let name = r.get("name")?;
            Some(json!({
                "name": name, "running": r.get("running").is_some_and(|v| v == "true"),
                "rx": number(r, "rx-byte").unwrap_or(0.0) as u64, "tx": number(r, "tx-byte").unwrap_or(0.0) as u64,
                "poe": poe_of(name),
            }))
        })
        .collect();

    // The port of the active default route: `192.168.1.1%ether1`, or the name of a PPPoE interface.
    let routes = api.call(&["/ip/route/print", "?dst-address=0.0.0.0/0", "?active=true"]).unwrap_or_default();
    let wan = routes.first().and_then(|r| r.get("immediate-gw").or_else(|| r.get("gateway"))).map(|g| g.rsplit('%').next().unwrap_or(g).to_string());

    // New models use `wifi`, older ones `wireless`; a router without radios has neither.
    let radios = api.call(&["/interface/wifi/registration-table/print"])
        .or_else(|_| api.call(&["/interface/wireless/registration-table/print"])).unwrap_or_default();
    let wifi: Vec<Value> = radios.iter().take(300).map(|r| json!({
        "mac": r.get("mac-address"), "port": r.get("interface"),
        "signal": r.get("signal").or_else(|| r.get("signal-strength")).and_then(|s| s.split('@').next()?.trim().parse::<i64>().ok()),
        "seconds": r.get("uptime").and_then(|t| seconds(t)),
        // `bytes` is "rx,tx" cumulative; the sum is this device's total data. `rate` is the negotiated link speed.
        "bytes": r.get("bytes").map(|b| b.split(',').filter_map(|n| n.trim().parse::<u64>().ok()).sum::<u64>()),
        "rate": r.get("tx-rate").or_else(|| r.get("rx-rate")).cloned(),
    })).collect();
    let guests = api.call(&["/ip/hotspot/active/print"]).map(|r| r.len()).ok();

    let names = radio_rows(api).map(|(_, key, rows)| rows.iter().take(32).map(|r| json!({
        "name": r.get("name"), "ssid": r.get(key), "on": r.get("disabled").is_none_or(|d| d != "true"),
    })).collect::<Vec<_>>()).unwrap_or_default();

    // Model, serial and firmware from the RouterBOARD; a CHR or x86 router has none, so these stay null.
    let board = api.call(&["/system/routerboard/print"]).unwrap_or_default();
    let board = board.first();
    out.insert("model".into(), json!(board.and_then(|b| b.get("model"))));
    out.insert("serial".into(), json!(board.and_then(|b| b.get("serial-number"))));
    out.insert("firmware".into(), json!(board.and_then(|b| b.get("current-firmware"))));

    out.insert("radios".into(), json!(names));
    out.insert("version".into(), json!(resource.get("version")));
    out.insert("board".into(), json!(resource.get("board-name")));
    out.insert("guests".into(), json!(guests));
    out.insert("wan".into(), json!(wan));
    out.insert("ports".into(), json!(ports));
    out.insert("wifi".into(), json!(wifi));
    // Bridges and members are read last, so these extra calls do not shift the earlier read sequence.
    let bridges_raw = api.call(&["/interface/bridge/print"]).unwrap_or_default();
    let bridge_ports = api.call(&["/interface/bridge/port/print"]).unwrap_or_default();
    let topology = bridge_list(&bridges_raw, &bridge_ports, &iface_rows);
    out.insert("bridges".into(), topology["bridges"].clone());
    out.insert("interfaces".into(), topology["interfaces"].clone());
    Ok(Value::Object(out))
}

/// The router's bridges and every interface's membership, for the setup page's interface picker.
/// `ports` is `/interface/bridge/port` (interface → bridge); `ifaces` is `/interface`. The tunnel and
/// loopback are left out: they are never a guest interface.
fn bridge_list(bridges: &[Row], ports: &[Row], ifaces: &[Row]) -> Value {
    let bridge_of = |name: &str| ports.iter()
        .find(|p| p.get("interface").map(String::as_str) == Some(name))
        .and_then(|p| p.get("bridge").cloned());
    let interfaces: Vec<Value> = ifaces.iter()
        .filter(|r| !matches!(r.get("type").map(String::as_str), Some("loopback" | "wg")))
        .take(64)
        .filter_map(|r| {
            let name = r.get("name")?;
            Some(json!({
                "name": name, "type": r.get("type"), "bridge": bridge_of(name),
                "running": r.get("running").is_some_and(|v| v == "true"),
            }))
        })
        .collect();
    let bridges: Vec<Value> = bridges.iter().take(32).filter_map(|b| {
        let name = b.get("name")?;
        let members: Vec<&String> = ports.iter()
            .filter(|p| p.get("bridge").map(String::as_str) == Some(name.as_str()))
            .filter_map(|p| p.get("interface")).collect();
        Some(json!({ "name": name, "interfaces": members }))
    }).collect();
    json!({ "bridges": bridges, "interfaces": interfaces })
}

/// The router's own Wi-Fi: the menu, what its name is called there, and the rows.
fn radio_rows<S: Read + Write>(api: &mut Api<S>) -> Option<(&'static str, &'static str, Vec<Row>)> {
    [("wifi", "configuration.ssid"), ("wireless", "ssid")].into_iter().find_map(|(menu, key)| api.call(&[&format!("/interface/{menu}/print")]).ok().map(|rows| (menu, key, rows)))
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Kind {
    #[default]
    Wifi,
    Restart,
    /// A box of the owner, by MAC address in `item`, passes the sign-in page (`on`) or no longer.
    Pass,
    /// The router fetches its newest setup and runs it; `ssid` is the one-time code.
    Setup,
    /// The phone in `item` is paying: its internet check passes for five minutes.
    Pay,
    /// The phone in `item` has paid: it goes online with the voucher in `ssid`.
    SignIn,
}

impl Kind {
    pub fn named(name: &str) -> Option<Kind> {
        Some(match name { "wifi" => Kind::Wifi, "restart" => Kind::Restart, "pass" => Kind::Pass, "setup" => Kind::Setup, "pay" => Kind::Pay, "signin" => Kind::SignIn, _ => return None })
    }

    /// For one guest who is waiting: done beside whatever else is being changed there.
    pub fn for_a_guest(self) -> bool {
        matches!(self, Kind::Pay | Kind::SignIn)
    }
}

/// A change an administrator asked for in NetOps, or one a guest who pays needs.
#[derive(Clone, Debug, Default)]
pub struct Change {
    pub kind: Kind,
    pub item: String,
    pub ssid: String,
    pub on: bool,
}

/// Text inside quotes in a RouterOS script. Everything but plain letters and digits goes in as a hex code, so a Wi-Fi name
/// can never become a command.
fn quoted(text: &str) -> String {
    text.bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("\\{b:02X}") }).collect()
}

const UPDATE: &str = "halcyon-update";

fn id_of(row: &Row) -> String {
    format!("=.id={}", row.get(".id").map_or("", String::as_str))
}

/// Leaves the one-time code for the job that the setup put on the router, and reads there how it ended. The job looks every 10 seconds.
fn update<S: Read + Write>(connect: &dyn Fn() -> Result<Api<S>, String>, mut api: Api<S>, code: &str, pause: Duration) -> Result<(&'static str, String), String> {
    let list = format!("?list={UPDATE}");
    if api.call(&["/system/scheduler/print", &format!("?name={UPDATE}")])?.is_empty() {
        return Ok(("failed", "Nothing was changed: this router has no update job yet. Copy its setup line and paste it there once.".into()));
    }
    for old in api.call(&["/ip/firewall/address-list/print", &list])? {
        api.call(&["/ip/firewall/address-list/remove", &id_of(&old)])?;
    }
    api.call(&["/ip/firewall/address-list/add", &format!("=list={UPDATE}"), "=address=10.88.0.1", &format!("=comment={code}"), "=timeout=10m"])?;
    for _ in 0..25 {
        std::thread::sleep(pause);
        let row = connect().and_then(|mut api| {
            let row = api.call(&["/ip/firewall/address-list/print", &list])?.into_iter().next();
            if let Some(r) = row.as_ref().filter(|r| r.get("comment").is_some_and(|c| c != code && c != "running")) {
                let _ = api.call(&["/ip/firewall/address-list/remove", &id_of(r)]);
            }
            Ok(row)
        });
        match row.ok().flatten().and_then(|r| r.get("comment").cloned()) {
            Some(end) if end == "done" => return Ok(("kept", String::new())),
            Some(end) if end != code && end != "running" => return Ok(("failed", format!("The router stopped part of the way: {}", end.trim_start_matches("failed: ")))),
            _ => {}
        }
    }
    Ok(("failed", "The router did not say how it ended. Look at its log, then send it again.".into()))
}

/// What a guest who pays needs, done at once and without an undo: it ends by itself.
fn for_guest<S: Read + Write>(api: &mut Api<S>, c: &Change) -> Result<(&'static str, String), String> {
    let host = api.call(&["/ip/hotspot/host/print", &format!("?mac-address={}", c.item)])?;
    let Some(ip) = host.first().and_then(|h| h.get("address")) else { return Ok(("failed", "that phone is not on the Wi-Fi any more".into())) };
    let done = if c.kind == Kind::Pay {
        // Anew each time: a second try gets its full five minutes.
        for old in api.call(&["/ip/firewall/address-list/print", "?list=halcyon-paying", &format!("?address={ip}")])? {
            let _ = api.call(&["/ip/firewall/address-list/remove", &id_of(&old)]);
        }
        api.call(&["/ip/firewall/address-list/add", "=list=halcyon-paying", &format!("=address={ip}"), "=timeout=5m"])
    } else if api.call(&["/ip/hotspot/active/print", &format!("?mac-address={}", c.item)])?.is_empty() {
        api.call(&["/ip/hotspot/active/login", &format!("=user={}", c.ssid), &format!("=password={}", c.ssid), &format!("=mac-address={}", c.item), &format!("=ip={ip}")])
    } else {
        Ok(vec![])
    };
    Ok(match done { Ok(_) => ("kept", String::new()), Err(why) => ("failed", why) })
}

/// Makes one change. The undo is on the router before the change is, and goes only after the server has come back and seen the
/// new value; so whatever breaks in between, the router puts the old value back itself. `Err`: nothing was done, try again.
pub fn change<S: Read + Write>(connect: &dyn Fn() -> Result<Api<S>, String>, c: &Change, pause: Duration) -> Result<(&'static str, String), String> {
    let mut api = connect()?;
    if c.kind.for_a_guest() {
        return for_guest(&mut api, c);
    }
    if !api.call(&["/system/scheduler/print", &format!("?name={UNDO}")])?.is_empty() {
        return Err("an earlier change is still being undone".into());
    }
    let failed = |why: String| Ok(("failed", format!("Nothing was changed: {why}")));
    if c.kind == Kind::Setup {
        return update(connect, api, &c.ssid, pause);
    }
    if c.kind == Kind::Restart {
        // A restarting router says nothing more; one that refused still answers.
        return match api.call(&["/system/reboot"]) {
            Err(why) if api.call(&["/system/identity/print"]).is_ok() => failed(why),
            _ => Ok(("kept", "It is restarting.".into())),
        };
    }
    if c.kind == Kind::Pass {
        let binding = api.call(&["/ip/hotspot/ip-binding/print", &format!("?mac-address={}", c.item)])?;
        let done = match (binding.first(), c.on) {
            (None, true) => api.call(&["/ip/hotspot/ip-binding/add", &format!("=mac-address={}", c.item), "=type=bypassed", "=comment=halcyon"]),
            // Only what NetOps added itself.
            (Some(b), false) if b.get("comment").is_some_and(|t| t == "halcyon") => api.call(&["/ip/hotspot/ip-binding/remove", &format!("=.id={}", b.get(".id").map_or("", String::as_str))]),
            _ => Ok(vec![]),
        };
        return match done { Ok(_) => Ok(("kept", String::new())), Err(why) => failed(why) };
    }
    let Some((menu, key, rows)) = radio_rows(&mut api) else { return failed("it has no Wi-Fi".into()) };
    let Some(row) = rows.iter().find(|r| r.get("name") == Some(&c.item)) else { return failed("that Wi-Fi is not there any more".into()) };
    let (Some(id), Some(old)) = (row.get(".id"), row.get(key)) else {
        return failed("the name of this Wi-Fi comes from a shared configuration; change it on the router".into());
    };
    let word = |off: bool| if off { "yes" } else { "no" };
    let was_off = row.get("disabled").is_some_and(|d| d == "true");
    let undo = format!(
        "/interface {menu} set [find name=\"{}\"] {key}=\"{}\" disabled={}; /system scheduler remove [find name=\"{UNDO}\"]",
        quoted(&c.item), quoted(old), word(was_off)
    );
    if let Err(why) = api.call(&["/system/scheduler/add", &format!("=name={UNDO}"), "=interval=2m", "=policy=read,write", "=comment=halcyon", &format!("=on-event={undo}")]) {
        return failed(why);
    }
    let armed = api.call(&["/system/scheduler/print", &format!("?name={UNDO}")])?;
    let Some(job) = armed.first().and_then(|r| r.get(".id")).cloned() else { return failed("the undo could not be prepared".into()) };
    let put = api.call(&[&format!("/interface/{menu}/set"), &format!("=.id={id}"), &format!("={key}={}", c.ssid), &format!("=disabled={}", word(!c.on))]);

    // A new connection each time: the old one could outlive a broken tunnel.
    for _ in 0..3 {
        std::thread::sleep(pause);
        let Ok(mut api) = connect() else { continue };
        let Some((_, _, rows)) = radio_rows(&mut api) else { continue };
        let Some(row) = rows.iter().find(|r| r.get("name") == Some(&c.item)) else { continue };
        let now_on = row.get("disabled").is_none_or(|d| d != "true");
        if row.get(key) != Some(&c.ssid) || now_on != c.on {
            break;
        }
        if api.call(&["/system/scheduler/remove", &format!("=.id={job}")]).is_ok() {
            return Ok(("kept", String::new()));
        }
    }
    Ok(("undone", match put {
        Err(why) => format!("The router refused it ({why}). It keeps the old setting."),
        Ok(_) => "It could not be confirmed afterwards, so the router puts the old setting back within two minutes.".into(),
    }))
}

/// A device behind the router that the router itself checks for us: our server never joins the client's network.
#[derive(Clone, Debug, Default)]
pub struct Probe {
    pub id: String,
    pub mac: String,
    pub address: String,
    pub community: String,
    pub oids: Vec<String>,
    /// Columns of a table: every row is asked for, such as one per connected phone.
    pub lists: Vec<String>,
}

/// Pings each device and asks it the SNMP questions of its driver; also what announces itself on the network.
pub fn devices<S: Read + Write>(api: &mut Api<S>, probes: &[Probe], own: &[String]) -> Result<Value, String> {
    let arp = api.call(&["/ip/arp/print"]).unwrap_or_default();
    // This server may hang from the router itself. `own`: its addresses.
    let is_own = |mac: &str| own.iter().any(|o| o.eq_ignore_ascii_case(mac));
    // The bridge knows which cable port each box is on. Its own addresses (`local`) are not boxes.
    let hosts: Vec<(String, String)> = api.call(&["/interface/bridge/host/print"]).unwrap_or_default().iter()
        .filter(|h| h.get("local").is_none_or(|l| l != "true"))
        .filter(|h| h.get("mac-address").is_none_or(|m| !is_own(m)))
        .filter_map(|h| Some((h.get("mac-address")?.to_uppercase(), h.get("on-interface").or_else(|| h.get("interface"))?.clone())))
        .collect();
    let port_of = |mac: &str| hosts.iter().find(|(m, _)| m.eq_ignore_ascii_case(mac)).map(|(_, port)| port.clone())
        .or_else(|| arp.iter().find(|a| a.get("mac-address").is_some_and(|m| m.eq_ignore_ascii_case(mac))).and_then(|a| a.get("interface").cloned()));
    let mut answers = vec![];
    for p in probes.iter().take(64) {
        let by_mac = || arp.iter().find(|a| !p.mac.is_empty() && a.get("mac-address").is_some_and(|m| m.eq_ignore_ascii_case(&p.mac))).and_then(|a| a.get("address").cloned());
        // The address it has now wins over the one written down: a basic extender often gets a new one.
        let Some(address) = by_mac().or_else(|| (!p.address.is_empty()).then(|| p.address.clone())) else {
            answers.push(json!({ "id": p.id, "up": false, "error": "no address: it has not been seen on this network" }));
            continue;
        };
        let pings = api.call(&["/ping", &format!("=address={address}"), "=count=2"])?;
        let answered = |rows: &[Row]| rows.iter().any(|r| number(r, "received").is_some_and(|n| n > 0.0));
        let mut up = answered(&pings);
        // A home router on its Internet port drops pings, but it must still say which MAC address it has.
        let mut closed = false;
        if let Some(port) = arp.iter().find(|a| !up && a.get("address") == Some(&address)).and_then(|a| a.get("interface")) {
            closed = api.call(&["/ping", &format!("=address={address}"), &format!("=interface={port}"), "=arp-ping=yes", "=count=2"]).is_ok_and(|r| answered(&r));
            up = closed;
        }
        let mut snmp = Map::new();
        let mut word = p.community.as_str();
        if up && !p.community.is_empty() {
            // Its own word first, then the one boxes leave the factory with: many have SNMP on and nobody typed ours.
            let words = [p.community.as_str(), "public"];
            for community in &words[(p.community == "public") as usize..] {
                if !snmp.is_empty() {
                    break;
                }
                word = community;
                for oid in p.oids.iter().take(40) {
                    let asked = api.call(&["/tool/snmp-get", &format!("=address={address}"), &format!("=community={community}"), &format!("=oid={oid}")]);
                    if let Some(value) = asked.ok().and_then(|rows| rows.into_iter().find_map(|mut r| r.remove("value"))) {
                        snmp.insert(oid.clone(), json!(value));
                    }
                    // Every SNMP device answers the first question. With a wrong word the router waits seconds for each one.
                    if snmp.is_empty() {
                        break;
                    }
                }
            }
        }
        // Only a device that answered: a silent one would be waited for once per question.
        if !snmp.is_empty() {
            for oid in p.lists.iter().take(12) {
                if let Ok(rows) = api.call(&["/tool/snmp-walk", &format!("=address={address}"), &format!("=community={word}"), &format!("=oid={oid}")]) {
                    // A walk may run on into the next column. An empty cell keeps its place, so that columns match row by row.
                    let inside = |r: &Row| r.get("oid").is_none_or(|o| o.trim_start_matches('.').starts_with(&format!("{oid}.")));
                    let values: Vec<String> = rows.into_iter().filter(inside).map(|mut r| r.remove("value").unwrap_or_default()).take(500).collect();
                    snmp.insert(oid.clone(), json!(values));
                }
            }
        }
        let mut answer = json!({ "id": p.id, "up": up, "closed": closed, "address": address, "snmp": snmp });
        if word != p.community && !answer["snmp"].as_object().is_none_or(Map::is_empty) {
            answer["word"] = json!(word);
        }
        answers.push(answer);
    }
    let mut seen: Vec<Value> = api.call(&["/ip/neighbor/print"]).unwrap_or_default().iter().filter(|n| n.get("mac-address").is_none_or(|m| !is_own(m))).take(100).map(|n| json!({
        "mac": n.get("mac-address"), "address": n.get("address"), "name": n.get("identity"), "platform": n.get("platform"), "board": n.get("board"), "port": n.get("mac-address").and_then(|m| port_of(m)).or_else(|| n.get("interface").cloned()),
    })).collect();
    // People behind each port: every address there that is not one of the site's own boxes.
    let boxes: HashSet<String> = probes.iter().map(|p| p.mac.to_uppercase()).chain(seen.iter().filter_map(|s| s["mac"].as_str().map(str::to_uppercase))).collect();
    let mut people: HashMap<&str, HashSet<&str>> = HashMap::new();
    for (mac, port) in &hosts {
        let there = people.entry(port).or_default();
        if !boxes.contains(mac) {
            there.insert(mac);
        }
    }
    let people: HashMap<&str, usize> = people.into_iter().map(|(port, macs)| (port, macs.len())).collect();
    let places: HashMap<&str, String> = probes.iter().filter(|p| !p.mac.is_empty()).filter_map(|p| Some((p.mac.as_str(), port_of(&p.mac)?))).collect();
    // Boxes that do not announce themselves still asked for an address. Signed-in guests are left out.
    let guests: Vec<String> = api.call(&["/ip/hotspot/active/print"]).unwrap_or_default().iter().filter_map(|g| g.get("mac-address").map(|m| m.to_uppercase())).collect();
    let leases = api.call(&["/ip/dhcp-server/lease/print", "?status=bound"]).unwrap_or_default();
    for l in &leases {
        let Some(mac) = l.get("mac-address").map(|m| m.to_uppercase()) else { continue };
        let known = is_own(&mac) || guests.contains(&mac) || seen.iter().any(|s| s["mac"].as_str().is_some_and(|m| m.eq_ignore_ascii_case(&mac)));
        if !known && seen.len() < 150 {
            seen.push(json!({ "mac": mac, "address": l.get("address"), "name": l.get("host-name"), "platform": "", "board": "", "port": port_of(&mac).or_else(|| l.get("server").cloned()) }));
        }
    }
    let leased = |mac: &str| leases.iter().find(|l| l.get("mac-address").is_some_and(|m| m.eq_ignore_ascii_case(mac)));
    // A home router with its cable in a LAN port, or a box with a fixed address, never asks for one. The bridge still sees it.
    // The radios of a known box have its address but for the first or the last pair.
    let radio = |mac: &str| boxes.iter().any(|b| b.get(3..14).is_some() && b.get(3..14) == mac.get(3..14));
    for (mac, port) in &hosts {
        let known = guests.contains(mac) || leased(mac).is_some() || radio(mac) || seen.iter().any(|s| s["mac"].as_str().is_some_and(|m| m.eq_ignore_ascii_case(mac)));
        if !known && seen.len() < 150 {
            let address = arp.iter().find(|a| a.get("mac-address").is_some_and(|m| m.eq_ignore_ascii_case(mac))).and_then(|a| a.get("address"));
            seen.push(json!({ "mac": mac, "address": address, "name": null, "platform": "", "board": "", "port": port, "quiet": true }));
        }
    }
    // Who is signed in, and at which port: a home router that a guest signed in through is among them.
    let signed_in: Vec<Value> = guests.iter().take(500).map(|mac| {
        let lease = leased(mac);
        json!({ "mac": mac, "address": lease.and_then(|l| l.get("address")), "name": lease.and_then(|l| l.get("host-name")), "port": port_of(mac) })
    }).collect();
    // One MAC address holding several guest addresses is an extender that hides the phones behind it.
    let mut per_mac: HashMap<String, usize> = HashMap::new();
    let on_hotspot = api.call(&["/ip/hotspot/host/print"]).unwrap_or_default();
    for h in &on_hotspot {
        if let Some(mac) = h.get("mac-address") {
            *per_mac.entry(mac.to_uppercase()).or_default() += 1;
        }
    }
    let shared: Vec<&String> = per_mac.iter().filter(|(_, n)| **n > 1).map(|(mac, _)| mac).collect();
    // Where the internet comes from now, whichever port that is: `address%interface` of each default route in use.
    for r in api.call(&["/ip/route/print", "?dst-address=0.0.0.0/0", "?active=true"]).unwrap_or_default() {
        let Some((gateway, interface)) = r.get("immediate-gw").and_then(|g| g.split_once('%')) else { continue };
        for s in seen.iter_mut() {
            if s["port"].as_str().is_some_and(|p| p.split(',').any(|p| p == interface)) {
                s["uplink"] = json!(true);
            }
        }
        let mac = arp.iter().find(|a| a.get("address").is_some_and(|a| a == gateway)).and_then(|a| a.get("mac-address"));
        if let Some(mac) = mac {
            match seen.iter_mut().find(|s| s["mac"].as_str().is_some_and(|m| m.eq_ignore_ascii_case(mac))) {
                Some(s) => s["gateway"] = json!(true),
                None => seen.push(json!({ "mac": mac, "address": gateway, "name": null, "platform": "", "board": "", "port": interface, "uplink": true, "gateway": true })),
            }
        }
    }
    // Addresses the router caught passing on other devices' traffic (`microtik` 0.15.0 makes the rule): a box in router mode, or a phone's own hotspot.
    let caught = api.call(&["/ip/firewall/address-list/print", "?list=halcyon-behind"]).unwrap_or_default();
    let hidden: HashSet<String> = caught.iter().filter_map(|c| c.get("address")).filter_map(|address| {
        on_hotspot.iter().chain(&arp).find(|h| h.get("address") == Some(address)).and_then(|h| h.get("mac-address")).map(|m| m.to_uppercase())
    }).collect();
    Ok(json!({ "answers": answers, "seen": seen, "signed_in": signed_in, "shared": shared, "hidden": hidden, "places": places, "people": people }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// Answers from a script; what is written is kept.
    struct Fake {
        answers: Cursor<Vec<u8>>,
        sent: Vec<u8>,
    }
    impl Read for Fake {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> { self.answers.read(buf) }
    }
    impl Write for Fake {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> { self.sent.write(buf) }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }

    fn fake(sentences: &[&[&str]]) -> Api<Fake> {
        let mut bytes = vec![];
        for s in sentences {
            for w in *s {
                bytes.extend(length(w.len()));
                bytes.extend(w.as_bytes());
            }
            bytes.push(0);
        }
        Api { stream: Fake { answers: Cursor::new(bytes), sent: vec![] } }
    }

    fn row(pairs: &[(&str, &str)]) -> Row {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn bridges_and_their_ports_are_listed() {
        let bridges = [row(&[("name", "bridge_hostpot")]), row(&[("name", "bridge-LAN")])];
        let ports = [
            row(&[("interface", "wifi2-2.4G"), ("bridge", "bridge_hostpot")]),
            row(&[("interface", "ether2"), ("bridge", "bridge_hostpot")]),
            row(&[("interface", "ether5"), ("bridge", "bridge-LAN")]),
        ];
        let ifaces = [
            row(&[("name", "wifi2-2.4G"), ("type", "wifi"), ("running", "true")]),
            row(&[("name", "ether2"), ("type", "ether"), ("running", "true")]),
            row(&[("name", "ether5"), ("type", "ether"), ("running", "false")]),
            row(&[("name", "halcyon"), ("type", "wg")]),
        ];
        let v = bridge_list(&bridges, &ports, &ifaces);
        assert_eq!(v["bridges"][0]["name"], "bridge_hostpot");
        assert_eq!(v["bridges"][0]["interfaces"], json!(["wifi2-2.4G", "ether2"]));
        let ifs = v["interfaces"].as_array().unwrap();
        assert!(ifs.iter().all(|i| i["name"] != "halcyon"), "the tunnel is not offered as a guest interface");
        assert_eq!(ifs.iter().find(|i| i["name"] == "ether2").unwrap()["bridge"], "bridge_hostpot");
        assert_eq!(ifs.iter().find(|i| i["name"] == "ether5").unwrap()["bridge"], "bridge-LAN");
    }

    #[test]
    fn lengths_are_written_as_routeros_expects() {
        assert_eq!(length(5), [5]);
        assert_eq!(length(0x80), [0x80, 0x80]);
        assert_eq!(length(0x4000), [0xc0, 0x40, 0x00]);
        assert_eq!(length(0x20_0000), [0xe0, 0x20, 0x00, 0x00]);
    }

    #[test]
    fn a_long_word_survives_the_round_trip() {
        let long = format!("=comment={}", "x".repeat(20_000));
        let rows = fake(&[&["!re", &long], &["!done"]]).call(&["/x"]).unwrap();
        assert_eq!(rows[0]["comment"].len(), 20_000);
    }

    #[test]
    fn a_refused_command_is_an_error_and_the_next_one_still_works() {
        let mut api = fake(&[&["!trap", "=message=no such command"], &["!done"], &["!re", "=a=1=2"], &["!done"]]);
        assert_eq!(api.call(&["/nope"]).unwrap_err(), "no such command");
        assert_eq!(api.call(&["/ok"]).unwrap()[0]["a"], "1=2");
    }

    #[test]
    fn times_are_read() {
        assert_eq!(seconds("1w2d3h4m5s"), Some(604_800 + 172_800 + 10_800 + 245));
        assert_eq!(seconds("45s"), Some(45));
        assert_eq!(seconds("12"), None);
        assert_eq!(seconds("99999999999999999999w"), None);
    }

    const WIFI: &[&str] = &["!re", "=.id=*1", "=name=wifi1", "=configuration.ssid=Old $name", "=disabled=false"];
    const CHANGED: &[&str] = &["!re", "=.id=*1", "=name=wifi1", "=configuration.ssid=New", "=disabled=false"];
    const DONE: &[&str] = &["!done"];
    const JOB: &[&str] = &["!re", "=.id=*9"];

    /// Runs a change against one canned answer per connection; gives the result and what was sent on each.
    fn try_change(c: &Change, connections: &[&[&[&str]]]) -> (Result<(&'static str, String), String>, Vec<String>) {
        use std::{cell::RefCell, rc::Rc};
        #[derive(Clone)]
        struct Shared(Rc<RefCell<Fake>>);
        impl Read for Shared { fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> { self.0.borrow_mut().read(b) } }
        impl Write for Shared {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> { self.0.borrow_mut().write(b) }
            fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
        }
        let all: Vec<Shared> = connections.iter().map(|s| Shared(Rc::new(RefCell::new(fake(s).stream)))).collect();
        let next = RefCell::new(0);
        let connect = || {
            *next.borrow_mut() += 1;
            all.get(*next.borrow() - 1).cloned().map(|stream| Api { stream }).ok_or("unreachable".to_string())
        };
        let result = change(&connect, c, Duration::ZERO);
        (result, all.iter().map(|s| String::from_utf8_lossy(&s.0.borrow().sent).into_owned()).collect())
    }

    fn rename() -> Change { Change { item: "wifi1".into(), ssid: "New".into(), on: true, ..Default::default() } }

    #[test]
    fn a_change_is_kept_only_after_coming_back() {
        let first: &[&[&str]] = &[DONE, WIFI, DONE, DONE, JOB, DONE, DONE];
        let (result, sent) = try_change(&rename(), &[first, &[CHANGED, DONE, DONE]]);
        assert_eq!(result.unwrap().0, "kept");
        let (arm, set) = (sent[0].find("/system/scheduler/add").unwrap(), sent[0].find("/interface/wifi/set").unwrap());
        assert!(arm < set, "the undo is there before the change");
        assert!(sent[0].contains(r#"configuration.ssid="Old\20\24name" disabled=no"#), "the undo holds the old name, harmless");
        assert!(sent[1].contains("/system/scheduler/remove") && sent[1].contains("=.id=*9"));
    }

    #[test]
    fn without_a_way_back_the_router_undoes_it() {
        let first: &[&[&str]] = &[DONE, WIFI, DONE, DONE, JOB, DONE, DONE];
        assert_eq!(try_change(&rename(), &[first]).0.unwrap().0, "undone", "the server never came back");
        let (result, sent) = try_change(&rename(), &[first, &[WIFI, DONE]]);
        assert_eq!(result.unwrap().0, "undone", "the old name is still there");
        assert!(!sent[1].contains("scheduler/remove"), "so the undo stays");
    }

    #[test]
    fn no_undo_no_change() {
        let trap: &[&str] = &["!trap", "=message=not enough permissions"];
        let (result, sent) = try_change(&rename(), &[&[DONE, WIFI, DONE, trap, DONE]]);
        assert_eq!(result.unwrap().0, "failed");
        assert!(!sent[0].contains("/interface/wifi/set"));
        let inherited: &[&str] = &["!re", "=.id=*1", "=name=wifi1"];
        assert_eq!(try_change(&rename(), &[&[DONE, inherited, DONE]]).0.unwrap().0, "failed", "the old name is not known");
        assert!(try_change(&rename(), &[&[JOB, DONE]]).0.is_err(), "an earlier undo is still waiting: later");
        assert!(try_change(&rename(), &[]).0.is_err(), "not reachable: nothing done");
    }

    #[test]
    fn a_box_passes_the_wall_once() {
        let c = Change { kind: Kind::Pass, item: "AA:BB:CC:DD:EE:01".into(), on: true, ..Default::default() };
        let (result, sent) = try_change(&c, &[&[DONE, DONE, DONE]]);
        assert_eq!(result.unwrap().0, "kept");
        assert!(sent[0].contains("/ip/hotspot/ip-binding/add") && sent[0].contains("=mac-address=AA:BB:CC:DD:EE:01"));
        let theirs: &[&str] = &["!re", "=.id=*3", "=comment=printer"];
        let (_, sent) = try_change(&Change { on: false, ..c }, &[&[DONE, theirs, DONE]]);
        assert!(!sent[0].contains("remove"), "a binding the owner made stays");
    }

    #[test]
    fn a_router_updates_itself_and_says_how_it_went() {
        let c = Change { kind: Kind::Setup, ssid: "CODE".into(), ..Default::default() };
        let running: &[&str] = &["!re", "=.id=*7", "=comment=running"];
        let end = |word: &'static str| -> Vec<&'static str> { vec!["!re", "=.id=*7", word] };
        let start: &[&[&str]] = &[DONE, JOB, DONE, DONE, DONE];
        let good = end("=comment=done");
        let (result, sent) = try_change(&c, &[start, &[running, DONE], &[&good, DONE, DONE]]);
        assert_eq!(result.unwrap().0, "kept");
        assert!(sent[0].contains("=comment=CODE"));
        assert!(sent[2].contains("/ip/firewall/address-list/remove"));
        let bad = end("=comment=failed: no such item");
        let (state, note) = try_change(&c, &[start, &[&bad, DONE, DONE]]).0.unwrap();
        assert!(state == "failed" && note.ends_with("no such item"), "{note}");
        let (state, note) = try_change(&c, &[&[DONE, DONE]]).0.unwrap();
        assert!(state == "failed" && note.contains("paste it there once"), "set up before there was a job");
        assert_eq!(try_change(&c, &[start]).0.unwrap().0, "failed", "it never came back");
    }

    #[test]
    fn a_guest_pays_and_goes_online() {
        let host: &[&str] = &["!re", "=.id=*1", "=address=10.5.50.20"];
        let c = Change { kind: Kind::Pay, item: "AA:BB:CC:DD:EE:01".into(), ..Default::default() };
        let (result, sent) = try_change(&c, &[&[host, DONE, DONE, DONE]]);
        assert_eq!(result.unwrap().0, "kept");
        assert!(sent[0].contains("=list=halcyon-paying") && sent[0].contains("=address=10.5.50.20") && sent[0].contains("=timeout=5m"));
        let c = Change { kind: Kind::SignIn, ssid: "ABCD2345".into(), ..c };
        let (_, sent) = try_change(&c, &[&[host, DONE, DONE, DONE]]);
        assert!(sent[0].contains("/ip/hotspot/active/login") && sent[0].contains("=user=ABCD2345") && sent[0].contains("=ip=10.5.50.20"));
        let (result, sent) = try_change(&c, &[&[host, DONE, host, DONE]]);
        assert!(result.unwrap().0 == "kept" && !sent[0].contains("active/login"), "online already");
        assert_eq!(try_change(&c, &[&[DONE]]).0.unwrap().0, "failed", "it has left");
    }

    #[test]
    fn a_restart_that_is_refused_is_not_called_done() {
        let c = Change { kind: Kind::Restart, ..Default::default() };
        assert_eq!(try_change(&c, &[&[DONE]]).0.unwrap().0, "kept", "silence means it is restarting");
        let trap: &[&str] = &["!trap", "=message=not enough permissions"];
        assert_eq!(try_change(&c, &[&[DONE, trap, DONE, DONE]]).0.unwrap().0, "failed");
    }

    #[test]
    fn a_device_with_another_snmp_word_is_asked_once() {
        let probe = Probe { id: "a".into(), address: "10.5.50.20".into(), community: "wrong".into(), oids: vec!["1.1".into(), "1.2".into(), "1.3".into()], lists: vec!["1.9".into()], ..Default::default() };
        let mut api = fake(&[&["!done"], &["!done"], &["!re", "=received=1"], &["!done"], &["!done"], &["!done"], &["!done"], &["!done"], &["!done"], &["!done"]]);
        let v = devices(&mut api, &[probe], &[]).unwrap();
        assert_eq!((&v["answers"][0]["up"], &v["answers"][0]["snmp"]), (&json!(true), &json!({})));
        let sent = String::from_utf8_lossy(&api.stream.sent).to_string();
        assert_eq!((sent.matches("/tool/snmp-get").count(), sent.matches("/tool/snmp-walk").count()), (2, 0), "its own word once, the factory's once");
    }

    #[test]
    fn a_box_that_still_has_the_factory_word_is_read_with_it() {
        let probe = Probe { id: "a".into(), address: "10.5.50.20".into(), community: "ours".into(), oids: vec!["1.1".into()], lists: vec!["1.9".into()], ..Default::default() };
        let mut api = fake(&[&["!done"], &["!done"], &["!re", "=received=1"], &["!done"], &["!done"], &["!re", "=value=Lobby"], &["!done"], &["!re", "=oid=1.9.1", "=value=phone"], &["!done"]]);
        let v = devices(&mut api, &[probe], &[]).unwrap();
        assert_eq!((&v["answers"][0]["snmp"], &v["answers"][0]["word"]), (&json!({ "1.1": "Lobby", "1.9": ["phone"] }), &json!("public")));
        assert_eq!(String::from_utf8_lossy(&api.stream.sent).matches("=community=public").count(), 2);
    }

    #[test]
    fn boxes_in_router_mode_and_the_internet_side_are_seen() {
        let mut api = fake(&[
            &["!re", "=address=192.168.0.1", "=mac-address=0C:00:00:00:00:01", "=interface=wan2"], &["!done"],
            &["!re", "=mac-address=50:C7:BF:00:00:01", "=on-interface=ether3"], // its cable is in a LAN port: no address asked for
            &["!re", "=mac-address=C8:3A:35:00:00:02", "=on-interface=ether4"], // a guest signed in through it
            &["!re", "=mac-address=EE:74:D7:E1:F0:81", "=on-interface=ether6"], // a radio of the access point below
            &["!done"],
            &["!re", "=identity=ap", "=mac-address=EC:74:D7:E1:F0:80", "=interface=ether6"], &["!re", "=identity=up", "=mac-address=04:F4:1C:00:00:01", "=interface=ether10,wan2"], &["!done"],
            &["!re", "=mac-address=C8:3A:35:00:00:02"], &["!done"],
            &["!re", "=mac-address=C8:3A:35:00:00:02", "=host-name=Tenda", "=address=10.5.50.7"], &["!done"],
            &["!done"],
            &["!re", "=immediate-gw=192.168.0.1%wan2"], &["!done"],
            &["!re", "=list=halcyon-behind", "=address=192.168.0.1"], &["!re", "=list=halcyon-behind", "=address=10.5.50.99"], &["!done"], // the second one has left
        ]);
        let v = devices(&mut api, &[], &[]).unwrap();
        assert_eq!(v["hidden"], json!(["0C:00:00:00:00:01"]));
        let seen: Vec<_> = v["seen"].as_array().unwrap().iter().map(|s| (s["mac"].as_str().unwrap(), s["quiet"] == true, s["uplink"] == true, s["gateway"] == true)).collect();
        assert_eq!(seen, [("EC:74:D7:E1:F0:80", false, false, false), ("04:F4:1C:00:00:01", false, true, false), ("50:C7:BF:00:00:01", true, false, false), ("0C:00:00:00:00:01", false, true, true)]);
        assert_eq!(v["signed_in"], json!([{ "mac": "C8:3A:35:00:00:02", "address": "10.5.50.7", "name": "Tenda", "port": "ether4" }]));
    }

    #[test]
    fn devices_are_found_by_mac_pinged_and_asked() {
        let probes = [
            Probe { id: "a".into(), mac: "aa:bb:cc:dd:ee:01".into(), address: "10.5.50.9".into(), community: "c".into(), oids: vec!["1.3.6.1.2.1.1.5.0".into()], lists: vec!["1.9.1".into()] },
            Probe { id: "b".into(), mac: "AA:BB:CC:DD:EE:02".into(), ..Default::default() },
        ];
        let mut api = fake(&[
            &["!re", "=address=10.5.50.20", "=mac-address=AA:BB:CC:DD:EE:01", "=interface=bridge"], &["!done"],
            &["!re", "=mac-address=AA:BB:CC:DD:EE:01", "=on-interface=ether3"], &["!re", "=mac-address=AA:BB:CC:DD:EE:09", "=on-interface=ether3"],
            &["!re", "=mac-address=AA:BB:CC:DD:EE:08", "=on-interface=ether3"], &["!re", "=mac-address=AA:BB:CC:DD:EE:08", "=on-interface=ether3", "=vid=2"],
            &["!re", "=mac-address=AA:00:00:00:00:01", "=on-interface=ether4"], &["!re", "=mac-address=AA:00:00:00:00:FF", "=on-interface=ether4", "=local=true"], &["!re", "=mac-address=AA:00:00:00:00:07", "=on-interface=ether4"], &["!done"],
            &["!re", "=received=1"], &["!done"], &["!re", "=oid=1.3.6.1.2.1.1.5.0", "=value=Lobby"], &["!done"],
            &["!re", "=oid=1.9.1.1", "=value=phone"], &["!re", "=oid=1.9.1.2"], &["!re", "=oid=1.9.1.3", "=value=tablet"], &["!re", "=oid=1.9.2.1", "=value=next column"], &["!done"],
            &["!re", "=identity=sw1", "=mac-address=AA:00:00:00:00:01"], &["!done"],
            &["!re", "=mac-address=AA:00:00:00:00:03"], &["!done"],
            &["!re", "=mac-address=AA:00:00:00:00:07", "=host-name=this-server"], &["!re", "=mac-address=AA:00:00:00:00:01"], &["!re", "=mac-address=AA:00:00:00:00:02", "=host-name=TL-WR840N"], &["!re", "=mac-address=AA:00:00:00:00:03"], &["!done"],
            &["!re", "=mac-address=AA:BB:CC:DD:EE:09"], &["!re", "=mac-address=aa:bb:cc:dd:ee:09"], &["!re", "=mac-address=AA:BB:CC:DD:EE:08"], &["!done"],
        ]);
        let v = devices(&mut api, &probes, &["aa:00:00:00:00:07".into()]).unwrap();
        assert_eq!(v["answers"][0], json!({ "id": "a", "up": true, "closed": false, "address": "10.5.50.20", "snmp": { "1.3.6.1.2.1.1.5.0": "Lobby", "1.9.1": ["phone", "", "tablet"] } }));
        let names: Vec<_> = v["seen"].as_array().unwrap().iter().map(|s| s["name"].as_str()).collect();
        assert_eq!(names, [Some("sw1"), Some("TL-WR840N")], "a quiet box is listed once, a signed-in guest is not");
        assert_eq!(v["answers"][1]["up"], false);
        assert_eq!(v["places"], json!({ "aa:bb:cc:dd:ee:01": "ether3" }));
        assert_eq!(v["seen"][0]["port"], "ether4", "the cable port, not the bridge");
        assert_eq!(v["people"], json!({ "ether3": 2, "ether4": 0 }), "one phone on two networks counts once; boxes and the router itself do not count");
        assert_eq!((v["seen"][0]["name"].as_str(), v["shared"].clone()), (Some("sw1"), json!(["AA:BB:CC:DD:EE:09"])));
        let asked = String::from_utf8_lossy(&api.stream.sent).into_owned();
        assert!(asked.contains("=address=10.5.50.20") && !asked.contains("10.5.50.9"));
    }

    #[test]
    fn a_box_that_drops_pings_is_found_by_its_mac_address() {
        let probes = [Probe { id: "tp".into(), mac: "E4:FA:C4:00:00:01".into(), ..Default::default() }];
        let arp: &[&str] = &["!re", "=address=10.5.50.30", "=mac-address=E4:FA:C4:00:00:01", "=interface=bridge"];
        for (reply, up) in [("=received=2", true), ("=received=0", false)] {
            let mut api = fake(&[arp, &["!done"], &["!done"], &["!re", "=received=0"], &["!done"], &["!re", reply], &["!done"], &["!done"], &["!done"], &["!done"], &["!done"]]);
            let v = devices(&mut api, &probes, &[]).unwrap();
            assert_eq!((v["answers"][0]["up"].as_bool(), v["answers"][0]["closed"].as_bool()), (Some(up), Some(up)));
            let asked = String::from_utf8_lossy(&api.stream.sent).into_owned();
            assert!(asked.contains("=arp-ping=yes") && asked.contains("=interface=bridge"));
        }
    }

    #[test]
    fn a_router_without_sensors_or_radios_still_reports() {
        let v = health(&mut fake(&[
            &["!re", "=cpu-load=7", "=cpu-count=16", "=cpu-frequency=2000", "=total-memory=1000", "=free-memory=750", "=uptime=1h", "=version=7.25.3", "=board-name=hAP ax^2"], &["!done"],
            &["!trap", "=message=no such command"], &["!done"], // sensors
            &["!done"], // PoE: none
            &["!re", "=name=ether1", "=type=ether", "=running=true", "=rx-byte=10", "=tx-byte=20"], &["!re", "=name=halcyon", "=type=wg"], &["!done"],
            &["!re", "=immediate-gw=192.168.1.1%ether1"], &["!done"],
            &["!trap", "=message=no such command"], &["!done"], &["!trap", "=message=no such command"], &["!done"], // wifi + wireless registration
            &["!done"], // hotspot active: none
            &["!done"], // radios: none
            &["!done"], // RouterBOARD: none (CHR/x86-style)
        ])).unwrap();
        assert_eq!((v["cpu"].as_f64(), v["memory"].as_f64(), v["uptime"].as_f64()), (Some(7.0), Some(25.0), Some(3600.0)));
        assert_eq!((v["memory_total"].as_f64(), v["memory_free"].as_f64(), v["cpu_count"].as_f64(), v["cpu_mhz"].as_f64()), (Some(1000.0), Some(750.0), Some(16.0), Some(2000.0)));
        assert!(v.get("temperature").is_none() && v.get("disk").is_none() && v.get("disk_total").is_none());
        assert_eq!(v["ports"], json!([{ "name": "ether1", "running": true, "rx": 10, "tx": 20, "poe": null }]));
        assert_eq!(v["wan"], "ether1");
        assert_eq!((v["wifi"].clone(), v["guests"].as_i64()), (json!([]), Some(0)));
    }

    #[test]
    fn poe_per_client_data_and_the_routerboard_are_reported_when_present() {
        let v = health(&mut fake(&[
            &["!re", "=cpu-load=5", "=total-memory=1000", "=free-memory=500", "=uptime=1h", "=version=7.25.3", "=board-name=hAP ax^2"], &["!done"],
            &["!re", "=name=cpu-temperature", "=value=80"], &["!done"], // sensors
            &["!re", "=name=ether1", "=poe-out=auto-on"], &["!done"], // PoE
            &["!re", "=name=ether1", "=type=ether", "=running=true", "=rx-byte=10", "=tx-byte=20"], &["!done"], // ports
            &["!re", "=immediate-gw=10.0.0.1%ether1"], &["!done"], // route
            &["!re", "=mac-address=AA:BB:CC:00:00:01", "=interface=wifi1", "=signal=-55", "=uptime=1h", "=bytes=1000,2000", "=tx-rate=866Mbps"], &["!done"], // wifi reg
            &["!re", "=user=guest"], &["!done"], // hotspot: one guest
            &["!re", "=name=wifi1", "=configuration.ssid=Acme", "=disabled=false"], &["!done"], // radios
            &["!re", "=model=RB-hAPax2", "=serial-number=ABC123", "=current-firmware=7.25.3"], &["!done"], // RouterBOARD
        ])).unwrap();
        assert_eq!(v["temperature"].as_f64(), Some(80.0));
        assert_eq!(v["ports"][0]["poe"], "auto-on");
        assert_eq!((v["wifi"][0]["signal"].as_i64(), v["wifi"][0]["bytes"].as_i64(), v["wifi"][0]["rate"].clone()), (Some(-55), Some(3000), json!("866Mbps")));
        assert_eq!((v["model"].clone(), v["serial"].clone(), v["firmware"].clone()), (json!("RB-hAPax2"), json!("ABC123"), json!("7.25.3")));
        assert_eq!(v["guests"].as_i64(), Some(1));
    }
}
