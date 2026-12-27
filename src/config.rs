use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;

#[derive(Deserialize, Debug, Clone, PartialEq)]
pub struct Config {
    /// Where Aether listens: on this machine (`http://127.0.0.1:8080`), or on another one through the private tunnel
    /// `wg-aether` (`http://10.87.0.1:8081`).
    pub aether_url: String,
    /// The organization's database name, as in `/api/hooks/<organization>/netops/...`.
    pub organization: String,
    pub radius_token: String,
    pub edge_state_token: String,
    pub edge_report_token: String,
    #[serde(default = "d_interface")]
    pub wg_interface: String,
    /// The server's own tunnel address; RADIUS listens here only.
    #[serde(default = "d_server")]
    pub listen_ip: String,
    #[serde(default = "d_auth")]
    pub auth_port: u16,
    #[serde(default = "d_acct")]
    pub acct_port: u16,
    #[serde(default = "d_state")]
    pub state_dir: String,
    #[serde(default = "d_poll")]
    pub poll_secs: u64,
    /// The tunnel addresses of this client, such as `["10.88.3.0/24"]`. Empty: all of them (a server with one client).
    #[serde(default)]
    pub blocks: Vec<String>,
}

/// The private network between this server and Aether's, and its WireGuard interface. Fixed, so the firewall can guard it.
pub const AETHER_NET: [u8; 3] = [10, 87, 0];
pub const AETHER_TUNNEL: &str = "wg-aether";

/// The answers carry RADIUS secrets, so Aether is on this machine or behind the private tunnel, nowhere else.
fn aether_url_ok(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else { return false };
    let Some((host, port)) = rest.strip_suffix('/').unwrap_or(rest).rsplit_once(':') else { return false };
    let private = host == "localhost" || host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback() || ip.octets()[..3] == AETHER_NET);
    private && port.parse::<u16>().is_ok_and(|p| p > 0)
}

/// `10.88.3.0/24` as its first and last address.
fn range(block: &str) -> Option<(u32, u32)> {
    let (ip, bits) = block.split_once('/')?;
    let (ip, bits) = (u32::from(ip.parse::<Ipv4Addr>().ok()?), bits.parse::<u32>().ok().filter(|b| (16..=32).contains(b))?);
    let size = 1u32 << (32 - bits);
    (ip % size == 0 && ip >> 16 == (10 << 8 | 88)).then_some((ip, ip + (size - 1)))
}

/// Nothing for others, and reading at most for our own group.
fn private(mode: u32, group: u32, ours: Option<u32>) -> bool {
    mode & 0o037 == 0 && (mode & 0o040 == 0 || ours == Some(group))
}

fn name_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn d_interface() -> String { "wg-netops".into() }
fn d_server() -> String { "10.88.0.1".into() }
fn d_auth() -> u16 { 1812 }
fn d_acct() -> u16 { 1813 }
fn d_state() -> String { "/var/lib/aether-edge".into() }
fn d_poll() -> u64 { 5 }

impl Config {
    /// The server's own settings while it has no client yet.
    pub fn server_defaults() -> Option<Config> {
        toml::from_str("aether_url = \"\"\norganization = \"\"\nradius_token = \"\"\nedge_state_token = \"\"\nedge_report_token = \"\"\n").ok()
    }

    /// Refuses a file other users can read: it holds the hook secrets. The edge's own group may read it, so that a program
    /// under another user, such as Aether Platform, can write it (mode 640).
    pub fn load(path: &str) -> Result<Config, String> {
        let file = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
        // The owner of /proc/self is the user and group this process runs as.
        if !private(file.mode(), file.gid(), std::fs::metadata("/proc/self").ok().map(|me| me.gid())) {
            return Err(format!("{path} must not be readable by others (chmod 600)"));
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let c: Config = toml::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
        if !aether_url_ok(&c.aether_url) {
            return Err(format!("{path}: aether_url must be on this machine (http://127.0.0.1:8080) or in the private tunnel {AETHER_TUNNEL} (http://10.87.0.1:8081): the answers carry RADIUS secrets"));
        }
        if !name_ok(&c.wg_interface) || c.wg_interface.len() > 15 || !c.listen_ip.parse::<Ipv4Addr>().is_ok_and(|ip| ip.octets()[..2] == [10, 88]) {
            return Err(format!("{path}: wg_interface is a short name, and listen_ip an address such as 10.88.0.1"));
        }
        if !name_ok(&c.organization) {
            return Err(format!("{path}: organization is letters, digits, - and _ only"));
        }
        if let Some(bad) = c.blocks.iter().find(|b| range(b).is_none()) {
            return Err(format!("{path}: {bad} is not a block inside 10.88.0.0/16, such as 10.88.3.0/24"));
        }
        Ok(c)
    }

    /// Whether a tunnel address is this client's.
    pub fn owns(&self, ip: &str) -> bool {
        let Ok(ip) = ip.parse::<Ipv4Addr>() else { return false };
        self.blocks.is_empty() || self.blocks.iter().filter_map(|b| range(b)).any(|(first, last)| (first..=last).contains(&u32::from(ip)))
    }

    fn overlaps(&self, other: &Config) -> bool {
        let all = |c: &Config| if c.blocks.is_empty() { vec![(0, u32::MAX)] } else { c.blocks.iter().filter_map(|b| range(b)).collect() };
        all(self).iter().any(|a| all(other).iter().any(|b| a.0 <= b.1 && b.0 <= a.1))
    }

    pub fn hook(&self, name: &str) -> String {
        format!("{}/api/hooks/{}/netops/{}", self.aether_url.trim_end_matches('/'), self.organization, name)
    }
}

/// The clients of this server by file: one settings file, or a folder with one `*.toml` per client. What is wrong comes
/// back as text. A file that became unreadable keeps the settings it had (`before`); so does the owner of an address
/// block that a second file claims.
pub fn load_all(path: &str, before: &BTreeMap<String, Config>) -> (BTreeMap<String, Config>, Vec<String>) {
    let (mut out, mut wrong) = (BTreeMap::new(), vec![]);
    let files: Vec<String> = if std::path::Path::new(path).is_dir() {
        match std::fs::read_dir(path) {
            Ok(list) => list.flatten().map(|f| f.path().to_string_lossy().into_owned()).filter(|f| f.ends_with(".toml")).collect(),
            Err(e) => return (before.clone(), vec![format!("{path}: {e}")]),
        }
    } else {
        vec![path.to_string()]
    };
    let mut read: Vec<(String, Config)> = vec![];
    for file in files {
        match Config::load(&file) {
            Ok(c) => read.push((file, c)),
            Err(e) => {
                wrong.push(e);
                read.extend(before.get(&file).map(|c| (file, c.clone())));
            }
        }
    }
    // Those already served come first, so a newcomer never takes over a block.
    // shortcut: after a restart the order is the file name, keep the owner on disk if files are ever edited by hand
    read.sort_by_key(|(file, _)| (!before.contains_key(file), file.clone()));
    for (file, c) in read {
        let server = |c: &Config| (c.wg_interface.clone(), c.listen_ip.clone(), c.auth_port, c.acct_port);
        let clash = out.iter().find(|(_, o): &(&String, &Config)| o.overlaps(&c) || o.organization == c.organization || server(o) != server(&c)).map(|(f, _)| f.clone());
        match clash {
            Some(other) => wrong.push(format!("{file}: not served, its organization, address block or server settings clash with {other}")),
            None => { out.insert(file, c); }
        }
    }
    (out, wrong)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn folder(name: &str, files: &[(&str, &str, &str)]) -> String {
        let dir = std::env::temp_dir().join(format!("aether-edge-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (file, org, blocks) in files { put(&dir.to_string_lossy(), file, org, blocks); }
        dir.to_string_lossy().into_owned()
    }

    fn put(dir: &str, file: &str, org: &str, blocks: &str) {
        let path = format!("{dir}/{file}");
        std::fs::write(&path, format!("aether_url = \"http://127.0.0.1:1\"\norganization = \"{org}\"\nradius_token = \"a\"\nedge_state_token = \"b\"\nedge_report_token = \"c\"\nblocks = [{blocks}]\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn only_the_edge_and_its_own_group_may_read_a_file() {
        assert!(private(0o100600, 5, Some(7)) && private(0o100640, 7, Some(7)));
        assert!(!private(0o100640, 5, Some(7)) && !private(0o100640, 5, None));
        assert!(!private(0o100644, 7, Some(7)) && !private(0o100660, 7, Some(7)) && !private(0o100604, 7, Some(7)));

        let dir = folder("private", &[("a.toml", "a", "\"10.88.1.0/24\"")]);
        let path = format!("{dir}/a.toml");
        for (mode, good) in [(0o640, true), (0o644, false)] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(Config::load(&path).is_ok(), good, "{mode:o}");
        }
    }

    #[test]
    fn each_client_has_its_own_addresses() {
        let dir = folder("own", &[("acme.toml", "acme", "\"10.88.1.0/24\""), ("beta.toml", "beta", "\"10.88.2.0/24\", \"10.88.9.0/24\"")]);
        let (all, wrong) = load_all(&dir, &BTreeMap::new());
        assert!(wrong.is_empty(), "{wrong:?}");
        let beta = &all[&format!("{dir}/beta.toml")];
        assert!(beta.owns("10.88.2.7") && beta.owns("10.88.9.254") && !beta.owns("10.88.1.7") && !beta.owns("nonsense"));
    }

    #[test]
    fn a_block_claimed_twice_stays_with_its_first_owner() {
        let dir = folder("twice", &[("zed.toml", "zed", "\"10.88.1.0/24\"")]);
        let (first, _) = load_all(&dir, &BTreeMap::new());
        put(&dir, "acme.toml", "acme", "\"10.88.1.128/25\"");
        let (now, wrong) = load_all(&dir, &first);
        assert_eq!((now.len(), wrong.len()), (1, 1));
        assert!(now.keys().all(|f| f.ends_with("zed.toml")));
    }

    #[test]
    fn a_broken_file_keeps_the_settings_it_had_and_a_removed_one_goes() {
        let dir = folder("broken", &[("acme.toml", "acme", "\"10.88.1.0/24\""), ("beta.toml", "beta", "\"10.88.2.0/24\"")]);
        let (first, _) = load_all(&dir, &BTreeMap::new());
        std::fs::write(format!("{dir}/acme.toml"), "not toml").unwrap();
        std::fs::remove_file(format!("{dir}/beta.toml")).unwrap();
        let (now, wrong) = load_all(&dir, &first);
        assert_eq!((now.len(), wrong.len()), (1, 1));
        assert_eq!(now.values().next().unwrap().organization, "acme");
    }

    #[test]
    fn aether_is_here_or_behind_the_private_tunnel() {
        for ok in ["http://127.0.0.1:8080", "http://localhost:7890/", "http://10.87.0.1:8081"] { assert!(aether_url_ok(ok), "{ok}"); }
        for bad in ["http://192.168.1.5:8080", "http://10.88.0.1:8080", "http://203.0.113.7:80", "https://example.com", "http://127.0.0.1.evil.example:80",
                    "http://127.0.0.1:80@evil.example:80", "http://10.87.0.1", "http://10.87.0.1:8081/x", ""] { assert!(!aether_url_ok(bad), "{bad}"); }
    }

    #[test]
    fn blocks_outside_the_tunnel_are_refused() {
        for bad in ["10.89.1.0/24", "10.88.1.5/24", "10.88.0.0/8", "10.88.1.0", "x/24"] { assert!(range(bad).is_none(), "{bad}"); }
        assert!(range("10.88.0.0/16").is_some());
    }
}
