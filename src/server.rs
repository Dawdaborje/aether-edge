//! What to answer to one RADIUS packet. Sockets and threads are in `main`; this is testable.

use crate::radius::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::RwLock;

/// Each known router's RADIUS secret.
pub type Clients = RwLock<HashMap<IpAddr, String>>;

fn dotted(v: Option<&[u8]>) -> String {
    match v {
        Some([a, b, c, d]) => format!("{a}.{b}.{c}.{d}"),
        _ => String::new(),
    }
}

fn secret_of(clients: &Clients, src: IpAddr) -> Option<Vec<u8>> {
    clients.read().ok()?.get(&src).map(|s| s.as_bytes().to_vec())
}

/// `None`: say nothing (an unknown sender, or a packet that is not genuine).
pub fn access(buf: &[u8], src: IpAddr, clients: &Clients, ask: &dyn Fn(&Value) -> Result<Value, String>) -> Option<Vec<u8>> {
    let secret = secret_of(clients, src)?;
    let req = parse(buf).filter(|p| p.code == ACCESS_REQUEST)?;
    if !access_request_is_genuine(buf, &secret) {
        return None;
    }
    let body = json!({
        "op": "auth", "router_ip": src.to_string(), "user_name": req.text(USER_NAME),
        "mac": req.text(CALLING_STATION_ID), "ip": dotted(req.get(FRAMED_IP)),
    });
    let ma = has_message_authenticator(buf);
    let rejected = |why: &str| reply(&req, ACCESS_REJECT, vec![(REPLY_MESSAGE, why.chars().take(100).collect::<String>().into_bytes())], &secret, ma);
    Some(match ask(&body) {
        Ok(v) if v["accept"].as_bool() == Some(true) => {
            let attrs = v["attributes"].as_object().map(reply_attributes).unwrap_or_default();
            reply(&req, ACCESS_ACCEPT, attrs, &secret, ma)
        }
        Ok(v) => rejected(v["reason"].as_str().unwrap_or("refused")),
        Err(_) => rejected("try again in a moment"), // Aether is down: new logins fail, as designed
    })
}

/// Always answers a genuine record; one Aether cannot take is handed to `keep`.
pub fn accounting(buf: &[u8], src: IpAddr, clients: &Clients, ask: &dyn Fn(&Value) -> Result<Value, String>, keep: &dyn Fn(&Value)) -> Option<Vec<u8>> {
    let secret = secret_of(clients, src)?;
    let req = parse(buf).filter(|p| p.code == ACCOUNTING_REQUEST)?;
    if !accounting_is_genuine(buf, &secret) {
        return None;
    }
    let status = match req.number(ACCT_STATUS_TYPE) {
        1 => Some("Start"),
        2 => Some("Stop"),
        3 => Some("Interim-Update"),
        _ => None,
    };
    if let Some(status) = status {
        let body = json!({
            "op": "acct", "router_ip": src.to_string(), "status": status, "user_name": req.text(USER_NAME),
            "session_id": req.text(ACCT_SESSION_ID), "mac": req.text(CALLING_STATION_ID), "ip": dotted(req.get(FRAMED_IP)),
            "input_octets": req.number(ACCT_INPUT_OCTETS), "output_octets": req.number(ACCT_OUTPUT_OCTETS),
            "input_gigawords": req.number(ACCT_INPUT_GIGAWORDS), "output_gigawords": req.number(ACCT_OUTPUT_GIGAWORDS),
            "session_secs": req.number(ACCT_SESSION_TIME),
            "terminate_cause": req.number(ACCT_TERMINATE_CAUSE),
        });
        if ask(&body).is_err() {
            keep(&body);
        }
    }
    Some(reply(&req, ACCOUNTING_RESPONSE, vec![], &secret, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const SECRET: &str = "abcdefghijklmnop1234";
    const ROUTER: &str = "10.88.0.2";

    fn clients() -> Clients {
        RwLock::new(HashMap::from([(ROUTER.parse().unwrap(), SECRET.to_string())]))
    }

    fn login(user: &str) -> Vec<u8> {
        encode(&Packet { code: ACCESS_REQUEST, id: 1, auth: [3; 16], attrs: vec![(USER_NAME, user.as_bytes().to_vec()), (CALLING_STATION_ID, b"AA-BB-CC-DD-EE-FF".to_vec())] })
    }

    fn accounting_packet(status: u32, secret: &str) -> Vec<u8> {
        let mut buf = encode(&Packet { code: ACCOUNTING_REQUEST, id: 2, auth: [0; 16], attrs: vec![
            (ACCT_STATUS_TYPE, status.to_be_bytes().to_vec()), (USER_NAME, b"ABCD2345".to_vec()), (ACCT_SESSION_ID, b"81c0001".to_vec()),
            (ACCT_INPUT_OCTETS, 1000u32.to_be_bytes().to_vec()), (ACCT_INPUT_GIGAWORDS, 1u32.to_be_bytes().to_vec()),
            (ACCT_SESSION_TIME, 120u32.to_be_bytes().to_vec()),
        ] });
        let signed = md5_for_test(&buf, secret.as_bytes());
        buf[4..20].copy_from_slice(&signed);
        buf
    }

    fn md5_for_test(buf: &[u8], secret: &[u8]) -> [u8; 16] {
        use md5::{Digest, Md5};
        let mut h = Md5::new();
        h.update(&buf[..4]);
        h.update([0u8; 16]);
        h.update(&buf[20..]);
        h.update(secret);
        h.finalize().into()
    }

    #[test]
    fn an_accepted_login_carries_the_limits() {
        let ask = |b: &Value| {
            assert_eq!((b["op"].as_str(), b["user_name"].as_str(), b["router_ip"].as_str()), (Some("auth"), Some("ABCD2345"), Some(ROUTER)));
            Ok(json!({ "accept": true, "attributes": { "Session-Timeout": 600, "Mikrotik-Rate-Limit": "512k/2000k" } }))
        };
        let out = access(&login("ABCD2345"), ROUTER.parse().unwrap(), &clients(), &ask).unwrap();
        let p = parse(&out).unwrap();
        assert_eq!(p.code, ACCESS_ACCEPT);
        assert_eq!(p.number(SESSION_TIMEOUT), 600);
        assert!(answer_is_genuine(&out, &[3; 16], SECRET.as_bytes()));
    }

    #[test]
    fn a_refusal_and_an_outage_both_reject_with_a_reason() {
        let no = |_: &Value| Ok(json!({ "accept": false, "reason": "this code has expired" }));
        let p = parse(&access(&login("x"), ROUTER.parse().unwrap(), &clients(), &no).unwrap()).unwrap();
        assert_eq!((p.code, p.text(REPLY_MESSAGE).as_str()), (ACCESS_REJECT, "this code has expired"));
        let down = |_: &Value| Err("down".to_string());
        let p = parse(&access(&login("x"), ROUTER.parse().unwrap(), &clients(), &down).unwrap()).unwrap();
        assert_eq!(p.code, ACCESS_REJECT);
    }

    #[test]
    fn strangers_get_no_answer() {
        let yes = |_: &Value| Ok(json!({ "accept": true }));
        assert!(access(&login("x"), "10.88.0.99".parse().unwrap(), &clients(), &yes).is_none(), "not a known router");
        assert!(access(&login("x"), "203.0.113.5".parse().unwrap(), &clients(), &yes).is_none());
        let acct = accounting_packet(1, SECRET);
        assert!(accounting(&acct, "10.88.0.99".parse().unwrap(), &clients(), &yes, &|_| {}).is_none());
    }

    #[test]
    fn accounting_is_checked_answered_and_kept_when_aether_is_down() {
        let kept = RefCell::new(vec![]);
        let down = |_: &Value| Err("down".to_string());
        let out = accounting(&accounting_packet(3, SECRET), ROUTER.parse().unwrap(), &clients(), &down, &|b| kept.borrow_mut().push(b.clone())).unwrap();
        assert_eq!(parse(&out).unwrap().code, ACCOUNTING_RESPONSE);
        let kept = kept.borrow();
        assert_eq!(kept.len(), 1);
        assert_eq!((kept[0]["status"].as_str(), kept[0]["input_octets"].as_u64(), kept[0]["input_gigawords"].as_u64()), (Some("Interim-Update"), Some(1000), Some(1)));
        assert_eq!(kept[0]["session_secs"], 120);
        assert!(accounting(&accounting_packet(3, "wrong-secret-123456"), ROUTER.parse().unwrap(), &clients(), &down, &|_| {}).is_none(), "wrong secret");
    }

    #[test]
    fn accounting_aether_took_is_not_kept() {
        let kept = RefCell::new(0);
        let ok = |_: &Value| Ok(json!({ "ok": true }));
        accounting(&accounting_packet(2, SECRET), ROUTER.parse().unwrap(), &clients(), &ok, &|_| *kept.borrow_mut() += 1).unwrap();
        assert_eq!(*kept.borrow(), 0);
    }
}
