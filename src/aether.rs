//! Talking to Aether's inbound hooks, on this machine only.

use crate::config::Config;
use serde_json::Value;
use std::io::Write;
use std::sync::Mutex;
use std::time::Duration;

pub struct Aether {
    cfg: Config,
    fast: ureq::Agent,
    slow: ureq::Agent,
    queue: Mutex<()>,
}

const QUEUE_LIMIT: usize = 100_000;

impl Aether {
    pub fn new(cfg: Config) -> Aether {
        // A router gives up on RADIUS after its 3 s timeout, so a login must be answered within 2.5 s.
        let agent = |ms| ureq::AgentBuilder::new().timeout(Duration::from_millis(ms)).build();
        Aether { cfg, fast: agent(2500), slow: agent(8000), queue: Mutex::new(()) }
    }

    fn post(&self, agent: &ureq::Agent, name: &str, header: &str, token: &str, body: &Value) -> Result<Value, String> {
        let reply = agent.post(&self.cfg.hook(name)).set(header, token).send_json(body.clone()).map_err(|e| match e {
            ureq::Error::Status(code, _) => format!("{name}: Aether answered {code}"),
            other => format!("{name}: {other}"),
        })?;
        let value: Value = reply.into_json().map_err(|e| format!("{name}: {e}"))?;
        // the hook may wrap the function's answer
        Ok(match value.get("data") { Some(d) if d.is_object() && value.get("accept").is_none() && value.get("routers").is_none() => d.clone(), _ => value })
    }

    pub fn radius(&self, body: &Value) -> Result<Value, String> {
        self.post(&self.fast, "radius", "x-netops-token", &self.cfg.radius_token, body)
    }

    pub fn edge_state(&self) -> Result<Value, String> {
        self.post(&self.slow, "edge_state", "x-netops-edge", &self.cfg.edge_state_token, &serde_json::json!({}))
    }

    pub fn edge_report(&self, body: &Value) -> Result<Value, String> {
        self.post(&self.slow, "edge_report", "x-netops-edge", &self.cfg.edge_report_token, body)
    }

    fn queue_path(&self) -> String {
        format!("{}/acct-queue.jsonl", self.cfg.state_dir)
    }

    /// Accounting Aether could not take now is kept on disk and replayed in order, so data use is not lost.
    pub fn keep_accounting(&self, body: &Value) {
        let _guard = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.queue_path();
        if std::fs::read_to_string(&path).map(|t| t.lines().count()).unwrap_or(0) >= QUEUE_LIMIT {
            eprintln!("accounting queue is full; dropping a record");
            return;
        }
        let result = std::fs::OpenOptions::new().create(true).append(true).open(&path).and_then(|mut f| writeln!(f, "{body}"));
        if let Err(e) = result {
            eprintln!("cannot keep accounting in {path}: {e}");
        }
    }

    /// Send what was kept, oldest first; stops at the first failure and keeps the rest.
    pub fn replay_accounting(&self) {
        let _guard = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.queue_path();
        let Ok(text) = std::fs::read_to_string(&path) else { return };
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        let mut sent = 0;
        for line in &lines {
            match serde_json::from_str::<Value>(line) {
                Ok(body) if self.radius(&body).is_err() => break,
                _ => sent += 1, // sent, or not valid JSON and never will be
            }
        }
        if sent > 0 {
            let rest = lines[sent..].join("\n");
            let _ = std::fs::write(&path, if rest.is_empty() { rest } else { rest + "\n" });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn config(port: u16) -> Config {
        toml_cfg(&format!(
            "aether_url = \"http://127.0.0.1:{port}\"\norganization = \"tok_org\"\nradius_token = \"rt\"\nedge_state_token = \"st\"\nedge_report_token = \"rp\"\n"
        ))
    }

    fn toml_cfg(text: &str) -> Config {
        toml::from_str(text).unwrap()
    }

    /// A one-shot fake Aether: answers with `body`, hands back the request it saw.
    fn fake(body: &'static str) -> (u16, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            // headers and body may arrive in separate reads: read until the sender goes quiet
            s.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
            let mut seen = vec![];
            let mut chunk = [0u8; 4096];
            while let Ok(n) = s.read(&mut chunk) {
                if n == 0 { break; }
                seen.extend_from_slice(&chunk[..n]);
            }
            let n = seen.len();
            write!(s, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).unwrap();
            String::from_utf8_lossy(&seen[..n]).into_owned()
        });
        (port, handle)
    }

    #[test]
    fn a_login_is_posted_to_the_radius_hook_with_its_token() {
        let (port, seen) = fake(r#"{"accept":true,"attributes":{"Session-Timeout":60}}"#);
        let answer = Aether::new(config(port)).radius(&serde_json::json!({ "op": "auth" })).unwrap();
        assert_eq!(answer["accept"], true);
        let request = seen.join().unwrap().to_lowercase();
        assert!(request.starts_with("post /api/hooks/tok_org/netops/radius "), "{request}");
        assert!(request.contains("x-netops-token: rt"));
    }

    #[test]
    fn a_wrapped_answer_is_unwrapped_and_a_dead_aether_is_an_error() {
        let (port, _seen) = fake(r#"{"data":{"routers":[],"disconnects":[]}}"#);
        assert_eq!(Aether::new(config(port)).edge_state().unwrap()["routers"], serde_json::json!([]));
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        assert!(Aether::new(config(closed)).radius(&serde_json::json!({})).is_err());
    }

    #[test]
    fn kept_accounting_is_replayed_in_order_and_cleared() {
        let dir = std::env::temp_dir().join(format!("aether-edge-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (port, seen) = fake(r#"{"ok":true}"#);
        let mut cfg = config(port);
        cfg.state_dir = dir.to_string_lossy().into_owned();
        let a = Aether::new(cfg);
        a.keep_accounting(&serde_json::json!({ "n": 1 }));
        a.replay_accounting();
        assert!(seen.join().unwrap().contains(r#"{"n":1}"#));
        assert_eq!(std::fs::read_to_string(dir.join("acct-queue.jsonl")).unwrap(), "");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
