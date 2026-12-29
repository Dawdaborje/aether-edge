//! aether-edge: the one program on the NetOps server. Answers RADIUS from routers, keeps WireGuard peers in step
//! with Aether, disconnects guests, and reports each router's tunnel state. It decides nothing: Aether does.

mod aether;
mod config;
mod lines;
mod radius;
mod routeros;
mod server;
mod tunnel;
mod wg;

use aether::Aether;
use config::Config;
use serde_json::{json, Value};
use server::Clients;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DISCONNECT_PORT: u16 = 3799;
const ONLINE_WITHIN_SECS: u64 = 180;
const MAX_IN_FLIGHT: usize = 64;
const HEALTH_EVERY: Duration = Duration::from_secs(60);
const READ_AT_ONCE: usize = 16;

/// A router to read figures from. `ip` is where we reach it (its tunnel address, or its direct
/// address when the tunnel is down); `id` is its tunnel address, which Aether files the figures under.
/// `watched`: someone has its page open, so it is read every round.
#[derive(Clone)]
struct Target {
    ip: IpAddr,
    id: IpAddr,
    password: String,
    watched: bool,
    probes: Vec<routeros::Probe>,
}
type Targets = RwLock<Vec<Target>>;

/// One client: an organization in Aether with its own routers. The tunnel address a packet comes from says whose it is.
struct Client {
    cfg: Config,
    aether: Arc<Aether>,
    routers: Clients,
    targets: Targets,
    /// The last whole and valid answer. `None`: Aether has not answered for this client yet.
    want: Mutex<Option<(Vec<wg::Desired>, Value)>>,
    last_error: Mutex<String>,
    /// Changes being made (no result yet) and made, until Aether no longer lists them: each is made once.
    changes: Mutex<HashMap<String, (IpAddr, Option<Value>)>>,
}

impl Client {
    fn new(cfg: &Config, folder: bool) -> Client {
        let mut own = cfg.clone();
        if folder {
            own.state_dir = format!("{}/{}", cfg.state_dir, cfg.organization); // each its own accounting queue
            if let Err(e) = std::fs::create_dir_all(&own.state_dir) {
                eprintln!("aether-edge: {}: {e}", own.state_dir);
            }
        }
        Client { cfg: cfg.clone(), aether: Arc::new(Aether::new(own)), routers: Default::default(), targets: Default::default(), want: Default::default(), last_error: Default::default(), changes: Default::default() }
    }

    /// Says a problem once, not every five seconds.
    fn say(&self, result: Result<(), String>) {
        let now = result.err().unwrap_or_default();
        let mut last = self.last_error.lock().unwrap_or_else(|e| e.into_inner());
        if !now.is_empty() && *last != now {
            eprintln!("aether-edge: {}: {now}", self.cfg.organization);
        }
        *last = now;
    }

    fn knows(&self, ip: IpAddr) -> bool {
        self.routers.read().is_ok_and(|r| r.contains_key(&ip))
    }
}

type All = RwLock<Vec<Arc<Client>>>;

fn everyone(all: &All) -> Vec<Arc<Client>> {
    all.read().map(|c| c.clone()).unwrap_or_default()
}

const USAGE: &str = "aether-edge [SETTINGS] [-w] [--key FILE] [--port N] [--down]
  SETTINGS  one client's file, or a folder with one file each (/etc/aether-edge.toml)
  -w        set the WireGuard network up by itself: asks for your sudo password when needed, and makes the key if there is none
  --key     the server's WireGuard private key (/etc/aether-edge.key); make one with: wg genkey
  --port    the UDP port routers connect to (51820)
  --down    take the tunnel and its firewall rules away, then stop";

struct Args {
    path: String,
    key: String,
    port: u16,
    down: bool,
    wireguard: bool,
}

fn args(given: impl Iterator<Item = String>) -> Option<Args> {
    let mut a = Args { path: "/etc/aether-edge.toml".into(), key: "/etc/aether-edge.key".into(), port: 51820, down: false, wireguard: false };
    let mut given = given;
    while let Some(word) = given.next() {
        match word.as_str() {
            "--key" => a.key = given.next()?,
            "--port" => a.port = given.next()?.parse().ok().filter(|p| *p > 0)?,
            "--down" => a.down = true,
            "-w" | "--wireguard" => a.wireguard = true,
            w if w.starts_with('-') => return None,
            _ => a.path = word,
        }
    }
    Some(a)
}

fn stop(problem: &str) -> ! {
    eprintln!("aether-edge: {problem}");
    std::process::exit(2)
}

fn main() {
    let Some(Args { path, key, port, down, wireguard }) = args(std::env::args().skip(1)) else {
        eprintln!("{USAGE}");
        std::process::exit(2)
    };
    if wireguard {
        if let Err(e) = tunnel::raise() {
            stop(&e);
        }
    }
    if let Err(e) = tunnel::drop_root() {
        stop(&e);
    }
    let folder = std::path::Path::new(&path).is_dir();
    let (mut configs, wrong) = config::load_all(&path, &BTreeMap::new());
    for e in &wrong {
        eprintln!("aether-edge: {e}");
    }
    // An empty folder is a server whose first client is still to come.
    let Some(server) = configs.values().next().cloned().or_else(|| if folder && wrong.is_empty() { Config::server_defaults() } else { None }) else {
        std::process::exit(2)
    };
    if down {
        match tunnel::down(&server) {
            Ok(()) => return println!("aether-edge: the tunnel and its firewall rules are gone"),
            Err(e) => stop(&e),
        }
    }
    if wireguard {
        match tunnel::make_key(&key) {
            Ok(true) => println!("aether-edge: made a new key in {key}; put the public key below in NetOps settings, and run each router's setup again"),
            Ok(false) => {}
            Err(e) => stop(&e),
        }
    }
    match tunnel::up(&server, &key, port) {
        Ok(public) => println!("aether-edge: tunnel up on port {port}, public key {public}"),
        Err(e) => stop(&e),
    }
    let all: Arc<All> = Arc::new(RwLock::new(configs.values().map(|c| Arc::new(Client::new(c, folder))).collect()));
    let in_flight = Arc::new(AtomicUsize::new(0));

    for (port, accounting) in [(server.auth_port, false), (server.acct_port, true)] {
        let addr = format!("{}:{}", server.listen_ip, port);
        let socket = Arc::new(UdpSocket::bind(&addr).unwrap_or_else(|e| {
            eprintln!("aether-edge: cannot listen on {addr}: {e}");
            std::process::exit(2)
        }));
        let (all, in_flight) = (all.clone(), in_flight.clone());
        std::thread::spawn(move || serve(&socket, accounting, &all, &in_flight));
    }

    // Its own thread: a router that answers slowly must not hold up tunnels or disconnects.
    let every = Duration::from_secs(server.poll_secs.max(1));
    {
        let all = all.clone();
        std::thread::spawn(move || watch_health(&all, every));
    }
    {
        let all = all.clone();
        std::thread::spawn(move || watch_lines(&all));
    }

    let mut said = wrong;
    let mut last_error = String::new();
    loop {
        let (now, wrong) = config::load_all(&path, &configs);
        if wrong != said {
            for e in &wrong {
                eprintln!("aether-edge: {e}");
            }
            said = wrong;
        }
        if now != configs {
            let old = everyone(&all);
            let next = now.values().map(|c| old.iter().find(|o| o.cfg == *c).cloned().unwrap_or_else(|| Arc::new(Client::new(c, folder)))).collect();
            if let Ok(mut all) = all.write() {
                *all = next;
            }
            configs = now;
        }
        let result = cycle(&server, &everyone(&all));
        let error = result.err().unwrap_or_default();
        if !error.is_empty() && error != last_error {
            eprintln!("aether-edge: {error}");
        }
        last_error = error;
        std::thread::sleep(every);
    }
}

fn serve(socket: &Arc<UdpSocket>, accounting: bool, all: &Arc<All>, in_flight: &Arc<AtomicUsize>) {
    let mut buf = [0u8; 4096];
    loop {
        let Ok((n, src)) = socket.recv_from(&mut buf) else { continue };
        if in_flight.fetch_add(1, Ordering::SeqCst) >= MAX_IN_FLIGHT {
            in_flight.fetch_sub(1, Ordering::SeqCst); // overloaded: drop, the router retries
            continue;
        }
        // The tunnel only lets a router send from its own address, so the address says which client asks.
        let Some(client) = everyone(all).into_iter().find(|c| c.knows(src.ip())) else {
            in_flight.fetch_sub(1, Ordering::SeqCst);
            continue;
        };
        let (packet, socket, in_flight) = (buf[..n].to_vec(), socket.clone(), in_flight.clone());
        std::thread::spawn(move || {
            let (aether, clients) = (&client.aether, &client.routers);
            let ask = |b: &Value| aether.radius(b);
            let answer = if accounting {
                server::accounting(&packet, src.ip(), clients, &ask, &|b| aether.keep_accounting(b))
            } else {
                server::access(&packet, src.ip(), clients, &ask)
            };
            if let Some(answer) = answer {
                let _ = socket.send_to(&answer, src);
            }
            in_flight.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn desired(state: &Value) -> Result<Vec<wg::Desired>, String> {
    let list = state["routers"].as_array().ok_or("the answer has no `routers` list")?;
    list.iter().map(|r| {
        let field = |k: &str| r[k].as_str().map(str::to_string).ok_or(format!("a router has no `{k}`"));
        Ok(wg::Desired { tunnel_ip: field("tunnel_ip")?, public_key: field("public_key")?, radius_secret: field("radius_secret")? })
    }).collect()
}

/// Read a router over the tunnel when its peer is up, or at its direct address when one is set and
/// the tunnel is down. The direct address must be a private LAN address, so a bad answer can only
/// ever make us talk to the local network, never out to the internet.
fn health_targets(state: &Value, table: &HashMap<IpAddr, String>) -> Vec<Target> {
    state["routers"].as_array().into_iter().flatten().filter_map(|r| {
        let id: IpAddr = r["tunnel_ip"].as_str()?.parse().ok()?;
        let password = r["read_password"].as_str().filter(|p| !p.is_empty())?.to_string();
        let word = |v: &Value| v.as_str().unwrap_or("").to_string();
        let probes = r["probes"].as_array().into_iter().flatten().map(|p| routeros::Probe {
            id: word(&p["id"]), mac: word(&p["mac"]), address: word(&p["address"]), community: word(&p["community"]),
            oids: p["oids"].as_array().into_iter().flatten().map(word).collect(),
            lists: p["lists"].as_array().into_iter().flatten().map(word).collect(),
        }).collect();
        let ip = if table.contains_key(&id) { id } else { r["address"].as_str().and_then(direct_address)? };
        Some(Target { ip, id, password, watched: r["watched"] == true, probes })
    }).collect()
}

/// A router's direct address, accepted only when it is a private LAN address or loopback.
fn direct_address(addr: &str) -> Option<IpAddr> {
    match addr.trim().parse().ok()? {
        IpAddr::V4(v4) if v4.is_private() || v4.is_loopback() => Some(IpAddr::V4(v4)),
        IpAddr::V6(v6) if v6.is_loopback() => Some(IpAddr::V6(v6)),
        _ => None,
    }
}

/// Whether a router answers on the RouterOS API port right now, for a quick "is it up" over a direct address.
fn reachable(ip: IpAddr) -> bool {
    std::net::TcpStream::connect_timeout(&SocketAddr::new(ip, routeros::API_PORT), Duration::from_millis(800)).is_ok()
}

/// The MAC addresses of this server, so it is not taken for a box or a guest at a router it is plugged into.
fn own_macs() -> Vec<String> {
    std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten()
        .filter_map(|i| std::fs::read_to_string(i.path().join("address")).ok())
        .map(|m| m.trim().to_string()).filter(|m| m.len() == 17 && m != "00:00:00:00:00:00").collect()
}

fn watch_health(all: &All, every: Duration) {
    let own = own_macs();
    let own = &own;
    let mut read_at: HashMap<IpAddr, Instant> = HashMap::new();
    let mut asked_at: HashMap<IpAddr, Instant> = HashMap::new();
    let mut last_error = String::new();
    loop {
        let clients = everyone(all);
        let targets: Vec<(Arc<Client>, Target)> = clients.iter().flat_map(|c| c.targets.read().map(|t| t.clone()).unwrap_or_default().into_iter().map(|t| (c.clone(), t))).collect();
        read_at.retain(|ip, _| targets.iter().any(|(_, t)| t.ip == *ip));
        asked_at.retain(|ip, _| targets.iter().any(|(_, t)| t.ip == *ip));
        let due: Vec<(Arc<Client>, Target)> = targets.into_iter().filter(|(_, t)| t.watched || read_at.get(&t.ip).is_none_or(|at| at.elapsed() >= HEALTH_EVERY)).collect();
        for group in due.chunks(READ_AT_ONCE) {
            // Devices once a minute, also while the router is watched: pinging dozens every few seconds helps nobody.
            let ask: Vec<bool> = group.iter().map(|(_, t)| asked_at.get(&t.ip).is_none_or(|at| at.elapsed() >= HEALTH_EVERY)).collect();
            let health: Vec<Value> = std::thread::scope(|scope| {
                let reads: Vec<_> = group.iter().zip(&ask).map(|((_, t), ask)| scope.spawn(move || {
                    let answer = routeros::Api::login(t.ip, routeros::READ_USER, &t.password).and_then(|mut api| {
                        let mut data = routeros::health(&mut api)?;
                        if *ask {
                            data["devices"] = routeros::devices(&mut api, &t.probes, own)?;
                        }
                        Ok(data)
                    });
                    match answer {
                        Ok(data) => json!({ "tunnel_ip": t.id.to_string(), "data": data }),
                        Err(e) => json!({ "tunnel_ip": t.id.to_string(), "error": e }),
                    }
                })).collect();
                reads.into_iter().map(|r| r.join().unwrap_or(Value::Null)).collect()
            });
            for ((_, t), asked) in group.iter().zip(ask) {
                if asked {
                    asked_at.insert(t.ip, Instant::now());
                }
                read_at.insert(t.ip, Instant::now());
            }
            for c in &clients {
                let mine: Vec<&Value> = group.iter().zip(&health).filter(|((owner, _), h)| Arc::ptr_eq(owner, c) && h.is_object()).map(|(_, h)| h).collect();
                if mine.is_empty() {
                    continue;
                }
                if let Err(e) = c.aether.edge_report(&json!({ "health": mine })) {
                    let e = format!("{}: router figures: {e}", c.cfg.organization);
                    if e != last_error {
                        eprintln!("aether-edge: {e}");
                        last_error = e;
                    }
                }
            }
        }
        std::thread::sleep(every);
    }
}

/// Once a minute: what is lost on each router's internet lines and on the way to its devices. Apart from `watch_health`, because it takes long.
fn watch_lines(all: &All) {
    let ear = &lines::Ear::open();
    let known = Mutex::new(lines::Providers::new());
    let said = Mutex::new(String::new());
    let mut turn = 0;
    loop {
        let started = Instant::now();
        let clients = everyone(all);
        let targets: Vec<(Arc<Client>, Target)> = clients.iter().flat_map(|c| c.targets.read().map(|t| t.clone()).unwrap_or_default().into_iter().map(|t| (c.clone(), t))).collect();
        for group in targets.chunks(READ_AT_ONCE) {
            std::thread::scope(|scope| {
                for (c, t) in group {
                    let (known, said) = (&known, &said);
                    scope.spawn(move || {
                        let measured = routeros::Api::login(t.ip, routeros::READ_USER, &t.password).and_then(|mut api| {
                            let mut mine = known.lock().unwrap_or_else(|e| e.into_inner()).clone();
                            let mut out = lines::lines(&mut api, t.id, ear, &mut mine)?;
                            known.lock().unwrap_or_else(|e| e.into_inner()).extend(mine.into_iter().filter(|((router, _), _)| *router == t.id));
                            out["tunnel_ip"] = json!(t.id.to_string());
                            let mut parts = vec![out];
                            // Many devices at once would be too much work for one report.
                            parts.extend(lines::devices(&mut api, &t.probes, turn).chunks(40).map(|d| json!({ "tunnel_ip": t.id.to_string(), "devices": d })));
                            Ok(parts)
                        });
                        // A router that cannot be reached is already told of by `watch_health`.
                        for out in measured.unwrap_or_default() {
                            if let Err(e) = c.aether.edge_report(&json!({ "loss": [out] })) {
                                let e = format!("{}: loss on the lines: {e}", c.cfg.organization);
                                let mut said = said.lock().unwrap_or_else(|e| e.into_inner());
                                if *said != e {
                                    eprintln!("aether-edge: {e}");
                                    *said = e;
                                }
                            }
                        }
                    });
                }
            });
        }
        turn += 1;
        std::thread::sleep(HEALTH_EVERY.saturating_sub(started.elapsed()).max(Duration::from_secs(5)));
    }
}

/// What a client may have: only its own addresses, and no address or key another client already has.
fn allowed(c: &Config, want: &[wg::Desired], taken: &[wg::Desired]) -> Result<(), String> {
    wg::validate(want, &c.listen_ip)?;
    for d in want {
        if !c.owns(&d.tunnel_ip) {
            return Err(format!("{}: not in this client's address block", d.tunnel_ip));
        }
        if taken.iter().any(|t| t.tunnel_ip == d.tunnel_ip || t.public_key == d.public_key) {
            return Err(format!("{}: its address or key belongs to another client", d.tunnel_ip));
        }
    }
    Ok(())
}

/// One round for all clients. A client whose Aether answer is missing or wrong keeps the routers it had; the others go on.
fn cycle(server: &Config, all: &[Arc<Client>]) -> Result<(), String> {
    let states: Vec<Result<Value, String>> = std::thread::scope(|scope| {
        let asks: Vec<_> = all.iter().map(|c| scope.spawn(move || c.aether.edge_state())).collect();
        asks.into_iter().map(|a| a.join().unwrap_or_else(|_| Err("the question to Aether failed".into()))).collect()
    });
    let kept = |c: &Client| c.want.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let mut fresh = vec![false; all.len()];
    for (n, (c, state)) in all.iter().zip(states).enumerate() {
        let others: Vec<wg::Desired> = all.iter().filter(|o| !Arc::ptr_eq(o, c)).filter_map(|o| kept(o)).flat_map(|(want, _)| want).collect();
        let result = state.and_then(|state| {
            let want = desired(&state)?;
            allowed(&c.cfg, &want, &others)?;
            Ok((want, state))
        });
        fresh[n] = result.is_ok();
        c.say(result.map(|w| *c.want.lock().unwrap_or_else(|e| e.into_inner()) = Some(w)));
    }

    let want: Vec<wg::Desired> = all.iter().filter_map(|c| kept(c)).flat_map(|(want, _)| want).collect();
    let mut plan = wg::plan(&wg::current(&server.wg_interface)?, &want);
    if all.iter().any(|c| kept(c).is_none()) {
        plan.remove.clear(); // after a restart, a client that has not answered yet must not lose its tunnels
    }
    wg::apply(&server.wg_interface, &plan)?;
    let peers = wg::current(&server.wg_interface)?;

    std::thread::scope(|scope| {
        for (c, fresh) in all.iter().zip(&fresh) {
            let Some((want, state)) = kept(c) else { continue };
            let peers = &peers;
            scope.spawn(move || {
                c.aether.replay_accounting();
                if *fresh {
                    c.say(client_round(c, &want, &state, peers));
                }
            });
        }
    });
    Ok(())
}

/// The rest of a round for one client: who may log in, whom to disconnect, and which tunnels are up.
fn client_round(c: &Arc<Client>, want: &[wg::Desired], state: &Value, peers: &[wg::Peer]) -> Result<(), String> {
    let table: HashMap<IpAddr, String> = want.iter().filter_map(|d| Some((d.tunnel_ip.parse().ok()?, d.radius_secret.clone()))).collect();
    *c.routers.write().map_err(|_| "poisoned")? = table.clone();
    *c.targets.write().map_err(|_| "poisoned")? = health_targets(state, &table);

    let changed = start_changes(c, state, &table);

    let mut done = vec![];
    for d in state["disconnects"].as_array().into_iter().flatten().take(50) {
        let (Some(session), Some(host)) = (d["session"].as_str(), d["packet"]["host"].as_str().and_then(|h| h.parse::<IpAddr>().ok())) else { continue };
        let (Some(secret), Some(attrs)) = (table.get(&host), d["packet"]["attributes"].as_object()) else { continue };
        if disconnect(&c.cfg.listen_ip, host, secret, radius::disconnect_attributes(attrs)) {
            done.push(session.to_string());
        }
    }
    let mut updated = vec![];
    for d in state["updates"].as_array().into_iter().flatten().take(50) {
        let (Some(session), Some(host)) = (d["session"].as_str(), d["packet"]["host"].as_str().and_then(|h| h.parse::<IpAddr>().ok())) else { continue };
        let (Some(secret), Some(attrs)) = (table.get(&host), d["packet"]["attributes"].as_object()) else { continue };
        let attrs = [radius::disconnect_attributes(attrs), radius::reply_attributes(attrs)].concat();
        // Any answer ends it: a session that is gone gets its limits at the next sign-in, and a refusal would only be repeated.
        if let Some(answer) = about_session(radius::COA_REQUEST, &c.cfg.listen_ip, host, secret, attrs) {
            if !radius::limits_are_settled(&answer) {
                eprintln!("aether-edge: {host} refused new limits for a guest (error {})", answer.number(radius::ERROR_CAUSE));
            }
            updated.push(session.to_string());
        }
    }

    let routers: Vec<Value> = want.iter().map(|d| {
        let handshake = peers.iter().find(|p| p.key == d.public_key).map(|p| p.handshake).unwrap_or(0);
        let on_tunnel = handshake > 0 && now().saturating_sub(handshake) <= ONLINE_WITHIN_SECS;
        // A router on the same network counts as online when it answers at its direct address, even with no tunnel.
        let direct = !on_tunnel && state["routers"].as_array().into_iter().flatten()
            .find(|r| r["tunnel_ip"].as_str() == Some(&d.tunnel_ip))
            .and_then(|r| r["address"].as_str()).and_then(direct_address).is_some_and(reachable);
        json!({ "tunnel_ip": d.tunnel_ip, "online": on_tunnel || direct })
    }).collect();
    c.aether.edge_report(&json!({ "routers": routers, "disconnected": done, "updated": updated, "changes": changed })).map(|_| ())
}

/// Starts what was asked for, one change at a time per router (guests who pay do not wait for it), each in its own thread. Gives the results to report.
fn start_changes(c: &Arc<Client>, state: &Value, table: &HashMap<IpAddr, String>) -> Vec<Value> {
    let asked: Vec<&Value> = state["changes"].as_array().into_iter().flatten().collect();
    let mut known = c.changes.lock().unwrap_or_else(|e| e.into_inner());
    known.retain(|id, (_, result)| result.is_none() || asked.iter().any(|a| a["id"] == id.as_str()));
    for a in asked {
        let (Some(id), Some(ip), Some(password)) = (a["id"].as_str(), a["tunnel_ip"].as_str().and_then(|ip| ip.parse::<IpAddr>().ok()), a["password"].as_str()) else { continue };
        let Some(kind) = routeros::Kind::named(a["kind"].as_str().unwrap_or("")) else { continue };
        let busy = known.contains_key(id) || (!kind.for_a_guest() && known.values().any(|(at, result)| *at == ip && result.is_none()));
        if busy || !table.contains_key(&ip) {
            continue;
        }
        let word = |k: &str| a[k].as_str().unwrap_or("").to_string();
        let what = routeros::Change { kind, item: word("item"), ssid: word("ssid"), on: a["on"] == true };
        known.insert(id.to_string(), (ip, None));
        let (c, id, password) = (c.clone(), id.to_string(), password.to_string());
        std::thread::spawn(move || {
            let result = routeros::change(&|| routeros::Api::login(ip, routeros::CHANGE_USER, &password), &what, Duration::from_secs(8));
            let mut known = c.changes.lock().unwrap_or_else(|e| e.into_inner());
            match result {
                Ok((state, note)) => { known.insert(id.clone(), (ip, Some(json!({ "id": id, "state": state, "note": note })))); }
                Err(_) => { known.remove(&id); } // nothing was done: the next round tries again, until NetOps gives up
            }
        });
    }
    known.values().filter_map(|(_, result)| result.clone()).collect()
}

static NEXT_ID: AtomicU8 = AtomicU8::new(1);

/// Send a Disconnect-Request. True when the guest is off; otherwise the next round tries again.
fn disconnect(from: &str, router: IpAddr, secret: &str, attrs: Vec<(u8, Vec<u8>)>) -> bool {
    if attrs.is_empty() {
        return true; // nothing identifies a session; do not retry forever
    }
    about_session(radius::DISCONNECT_REQUEST, from, router, secret, attrs).is_some_and(|p| {
        let off = radius::guest_is_off(&p);
        if !off {
            eprintln!("aether-edge: {router} refused to disconnect a guest (error {}), trying again", p.number(radius::ERROR_CAUSE));
        }
        off
    })
}

/// Ask a router something about a running session. Its genuine answer, or `None`.
fn about_session(code: u8, from: &str, router: IpAddr, secret: &str, attrs: Vec<(u8, Vec<u8>)>) -> Option<radius::Packet> {
    let (buf, auth) = radius::session_request(code, NEXT_ID.fetch_add(1, Ordering::SeqCst), attrs, secret.as_bytes());
    let socket = UdpSocket::bind(format!("{from}:0")).ok()?;
    let _ = socket.set_read_timeout(Some(Duration::from_secs(3)));
    socket.send_to(&buf, SocketAddr::new(router, DISCONNECT_PORT)).ok()?;
    let mut answer = [0u8; 4096];
    let (n, src) = socket.recv_from(&mut answer).ok()?;
    let genuine = src.ip() == router && radius::answer_is_genuine(&answer[..n], &auth, secret.as_bytes());
    genuine.then(|| radius::parse(&answer[..n])).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_on_the_command_line() {
        let read = |line: &str| args(line.split_whitespace().map(str::to_string));
        let a = read("/etc/edge.d --key /k --port 5000").unwrap();
        assert_eq!((a.path.as_str(), a.key.as_str(), a.port, a.down), ("/etc/edge.d", "/k", 5000, false));
        assert_eq!(read("").unwrap().port, 51820);
        assert!(read("--down").unwrap().down);
        assert!(read("clients -w").unwrap().wireguard && !read("clients").unwrap().wireguard);
        for bad in ["--key", "--port x", "--port 0", "--help"] { assert!(read(bad).is_none(), "{bad}"); }
    }

    #[test]
    fn a_client_cannot_take_another_clients_address_or_key() {
        let cfg: Config = toml::from_str("aether_url = \"http://127.0.0.1:1\"\norganization = \"beta\"\nradius_token = \"a\"\nedge_state_token = \"b\"\nedge_report_token = \"c\"\nblocks = [\"10.88.2.0/24\"]").unwrap();
        let router = |ip: &str, key: char| wg::Desired { tunnel_ip: ip.into(), public_key: format!("{}=", key.to_string().repeat(43)), radius_secret: "abcdefghijklmnop1234".into() };
        let acme = [router("10.88.1.2", 'A')];
        assert!(allowed(&cfg, &[router("10.88.2.2", 'B')], &acme).is_ok());
        assert!(allowed(&cfg, &[router("10.88.1.3", 'B')], &acme).is_err(), "an address outside its block");
        assert!(allowed(&cfg, &[router("10.88.2.2", 'A')], &acme).is_err(), "the key of another client's router");
    }

    #[test]
    fn figures_are_read_only_from_known_routers_with_a_password() {
        let table = HashMap::from([("10.88.0.2".parse().unwrap(), "s".to_string()), ("10.88.0.3".parse().unwrap(), "s".to_string())]);
        let state = json!({ "routers": [
            { "tunnel_ip": "10.88.0.2", "read_password": "pw", "watched": true },
            { "tunnel_ip": "10.88.0.3", "read_password": null },
            { "tunnel_ip": "192.168.1.1", "read_password": "pw" },
        ] });
        let targets = health_targets(&state, &table);
        assert_eq!(targets.len(), 1);
        assert!(targets[0].watched && targets[0].ip.to_string() == "10.88.0.2");
    }

    #[test]
    fn a_router_off_the_tunnel_is_read_at_its_private_direct_address() {
        let table = HashMap::new(); // nothing is up on the tunnel
        let state = json!({ "routers": [
            { "tunnel_ip": "10.88.0.2", "read_password": "pw", "address": "192.168.88.1", "watched": true },
            { "tunnel_ip": "10.88.0.3", "read_password": "pw", "address": "8.8.8.8" }, // a public address is refused
            { "tunnel_ip": "10.88.0.4", "read_password": "pw", "address": "" },        // none set: nothing to read
        ] });
        let targets = health_targets(&state, &table);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].ip.to_string(), "192.168.88.1", "reached at its direct address");
        assert_eq!(targets[0].id.to_string(), "10.88.0.2", "but filed under its tunnel address");
    }

    #[test]
    fn a_direct_address_must_be_on_the_local_network() {
        for ok in ["192.168.88.1", "10.5.0.1", "172.16.0.1", "127.0.0.1"] {
            assert!(direct_address(ok).is_some(), "{ok}");
        }
        for no in ["8.8.8.8", "1.1.1.1", "not-an-ip", ""] {
            assert!(direct_address(no).is_none(), "{no}");
        }
    }
}
