//! RADIUS packets (RFC 2865, 2866, 5176): just what a MikroTik Hotspot sends and needs.

use hmac::{Hmac, Mac};
use md5::{Digest, Md5};

pub const ACCESS_REQUEST: u8 = 1;
pub const ACCESS_ACCEPT: u8 = 2;
pub const ACCESS_REJECT: u8 = 3;
pub const ACCOUNTING_REQUEST: u8 = 4;
pub const ACCOUNTING_RESPONSE: u8 = 5;
pub const DISCONNECT_REQUEST: u8 = 40;
pub const DISCONNECT_ACK: u8 = 41;
pub const DISCONNECT_NAK: u8 = 42;
/// Change-of-Authorization: new limits for a session that is running.
pub const COA_REQUEST: u8 = 43;
pub const COA_ACK: u8 = 44;

pub const USER_NAME: u8 = 1;
pub const FRAMED_IP: u8 = 8;
pub const REPLY_MESSAGE: u8 = 18;
pub const SESSION_TIMEOUT: u8 = 27;
pub const CALLING_STATION_ID: u8 = 31;
pub const ACCT_STATUS_TYPE: u8 = 40;
pub const ACCT_INPUT_OCTETS: u8 = 42;
pub const ACCT_OUTPUT_OCTETS: u8 = 43;
pub const ACCT_SESSION_ID: u8 = 44;
pub const ACCT_SESSION_TIME: u8 = 46;
pub const ACCT_TERMINATE_CAUSE: u8 = 49;
pub const ACCT_INPUT_GIGAWORDS: u8 = 52;
pub const ACCT_OUTPUT_GIGAWORDS: u8 = 53;
pub const ACCT_INTERIM_INTERVAL: u8 = 85;
pub const ERROR_CAUSE: u8 = 101;
const SESSION_NOT_FOUND: u64 = 503;
pub const MESSAGE_AUTHENTICATOR: u8 = 80;
const VENDOR_SPECIFIC: u8 = 26;
const MIKROTIK: u32 = 14988;

#[derive(Debug, Clone, PartialEq)]
pub struct Packet {
    pub code: u8,
    pub id: u8,
    pub auth: [u8; 16],
    pub attrs: Vec<(u8, Vec<u8>)>,
}

impl Packet {
    pub fn get(&self, kind: u8) -> Option<&[u8]> {
        self.attrs.iter().find(|(k, _)| *k == kind).map(|(_, v)| v.as_slice())
    }

    pub fn text(&self, kind: u8) -> String {
        self.get(kind).map(|v| String::from_utf8_lossy(v).into_owned()).unwrap_or_default()
    }

    pub fn number(&self, kind: u8) -> u64 {
        self.get(kind).filter(|v| v.len() == 4).map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]) as u64).unwrap_or(0)
    }
}

/// `None` for anything that is not a well-formed packet.
pub fn parse(buf: &[u8]) -> Option<Packet> {
    if buf.len() < 20 {
        return None;
    }
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if len < 20 || len > buf.len() || len > 4096 {
        return None;
    }
    let mut attrs = vec![];
    let mut at = 20;
    while at < len {
        let size = *buf.get(at + 1)? as usize;
        if size < 2 || at + size > len {
            return None;
        }
        attrs.push((buf[at], buf[at + 2..at + size].to_vec()));
        at += size;
    }
    Some(Packet { code: buf[0], id: buf[1], auth: buf[4..20].try_into().ok()?, attrs })
}

pub fn encode(p: &Packet) -> Vec<u8> {
    let mut out = vec![p.code, p.id, 0, 0];
    out.extend_from_slice(&p.auth);
    for (kind, value) in &p.attrs {
        out.push(*kind);
        out.push((value.len() + 2) as u8);
        out.extend_from_slice(value);
    }
    let len = out.len() as u16;
    out[2..4].copy_from_slice(&len.to_be_bytes());
    out
}

fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Md5::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

/// The authenticator of an Accounting-Request or Disconnect-Request: MD5 of the packet with zeros in its place.
fn request_authenticator(buf: &[u8], secret: &[u8]) -> [u8; 16] {
    md5(&[&buf[..4], &[0u8; 16], &buf[20..], secret])
}

/// An Accounting-Request is genuine only if its authenticator matches this router's secret.
pub fn accounting_is_genuine(buf: &[u8], secret: &[u8]) -> bool {
    parse(buf).is_some_and(|p| p.auth == request_authenticator(&buf[..u16::from_be_bytes([buf[2], buf[3]]) as usize], secret))
}

fn message_authenticator(buf: &[u8], secret: &[u8]) -> [u8; 16] {
    let mut mac = <Hmac<Md5> as Mac>::new_from_slice(secret).expect("hmac takes any key length");
    mac.update(buf);
    mac.finalize().into_bytes().into()
}

fn ma_offset(buf: &[u8]) -> Option<usize> {
    let len = (u16::from_be_bytes([buf[2], buf[3]]) as usize).min(buf.len());
    let mut at = 20;
    while at + 2 <= len {
        let size = buf[at + 1] as usize;
        if size < 2 {
            return None;
        }
        if buf[at] == MESSAGE_AUTHENTICATOR && size == 18 {
            return Some(at + 2);
        }
        at += size;
    }
    None
}

pub fn has_message_authenticator(buf: &[u8]) -> bool {
    ma_offset(buf).is_some()
}

/// An Access-Request that carries a Message-Authenticator must have a correct one.
pub fn access_request_is_genuine(buf: &[u8], secret: &[u8]) -> bool {
    let Some(at) = ma_offset(buf) else { return true };
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let mut copy = buf[..len].to_vec();
    let claimed: [u8; 16] = copy[at..at + 16].try_into().unwrap();
    copy[at..at + 16].fill(0);
    message_authenticator(&copy, secret) == claimed
}

/// The answer to a request: its authenticator is computed from the request's. `with_ma` adds a Message-Authenticator.
pub fn reply(request: &Packet, code: u8, mut attrs: Vec<(u8, Vec<u8>)>, secret: &[u8], with_ma: bool) -> Vec<u8> {
    if with_ma {
        attrs.push((MESSAGE_AUTHENTICATOR, vec![0; 16]));
    }
    let mut out = encode(&Packet { code, id: request.id, auth: request.auth, attrs });
    if with_ma {
        let at = ma_offset(&out).expect("just added");
        let mac = message_authenticator(&out, secret);
        out[at..at + 16].copy_from_slice(&mac);
    }
    let auth = md5(&[&out, secret]);
    out[4..20].copy_from_slice(&auth);
    out
}

/// A request about one running session: `DISCONNECT_REQUEST` or `COA_REQUEST`.
pub fn session_request(code: u8, id: u8, attrs: Vec<(u8, Vec<u8>)>, secret: &[u8]) -> (Vec<u8>, [u8; 16]) {
    let mut out = encode(&Packet { code, id, auth: [0; 16], attrs });
    let auth = request_authenticator(&out, secret);
    out[4..20].copy_from_slice(&auth);
    (out, auth)
}

/// Is `buf` the router's genuine answer to the request that had `request_auth`?
pub fn answer_is_genuine(buf: &[u8], request_auth: &[u8; 16], secret: &[u8]) -> bool {
    let Some(p) = parse(buf) else { return false };
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    p.auth == md5(&[&buf[..4], request_auth, &buf[20..len], secret])
}

pub fn mikrotik(kind: u8, value: &[u8]) -> (u8, Vec<u8>) {
    let mut v = MIKROTIK.to_be_bytes().to_vec();
    v.push(kind);
    v.push((value.len() + 2) as u8);
    v.extend_from_slice(value);
    (VENDOR_SPECIFIC, v)
}

/// The attributes of an accepted login, from the names NetOps (through the driver) uses.
pub fn reply_attributes(map: &serde_json::Map<String, serde_json::Value>) -> Vec<(u8, Vec<u8>)> {
    let num = |k: &str| map.get(k).and_then(|v| v.as_u64()).and_then(|n| u32::try_from(n).ok()).map(|n| n.to_be_bytes().to_vec());
    let mut out = vec![];
    if let Some(v) = num("Session-Timeout") {
        out.push((SESSION_TIMEOUT, v));
    }
    if let Some(v) = num("Acct-Interim-Interval") {
        out.push((ACCT_INTERIM_INTERVAL, v));
    }
    if let Some(s) = map.get("Mikrotik-Rate-Limit").and_then(|v| v.as_str()).filter(|s| s.len() < 200) {
        out.push(mikrotik(8, s.as_bytes()));
    }
    if let Some(v) = num("Mikrotik-Total-Limit") {
        out.push(mikrotik(17, &v));
    }
    if let Some(v) = num("Mikrotik-Total-Limit-Gigawords") {
        out.push(mikrotik(18, &v));
    }
    // The Hotspot's status page can print this one: `$(radius18)`.
    if let Some(s) = map.get("Reply-Message").and_then(|v| v.as_str()).filter(|s| !s.is_empty() && s.len() < 200) {
        out.push((REPLY_MESSAGE, s.as_bytes().to_vec()));
    }
    out
}

/// Attributes of a disconnect, by NetOps's names.
pub fn disconnect_attributes(map: &serde_json::Map<String, serde_json::Value>) -> Vec<(u8, Vec<u8>)> {
    let mut out = vec![];
    for (name, kind) in [("User-Name", USER_NAME), ("Acct-Session-Id", ACCT_SESSION_ID)] {
        if let Some(s) = map.get(name).and_then(|v| v.as_str()).filter(|s| !s.is_empty() && s.len() < 250) {
            out.push((kind, s.as_bytes().to_vec()));
        }
    }
    if let Some(ip) = map.get("Framed-IP-Address").and_then(|v| v.as_str()).and_then(|s| s.parse::<std::net::Ipv4Addr>().ok()) {
        out.push((FRAMED_IP, ip.octets().to_vec()));
    }
    out
}

/// Did the router take the new limits, or is there no such session any more?
pub fn limits_are_settled(answer: &Packet) -> bool {
    answer.code == COA_ACK || answer.number(ERROR_CAUSE) == SESSION_NOT_FOUND
}

/// Is the guest off? Dropped (ACK), or a NAK saying there is no such session. Any other NAK means still online.
pub fn guest_is_off(answer: &Packet) -> bool {
    answer.code == DISCONNECT_ACK || (answer.code == DISCONNECT_NAK && answer.number(ERROR_CAUSE) == SESSION_NOT_FOUND)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SECRET: &[u8] = b"abcdefghijklmnop1234";

    fn request(code: u8, attrs: Vec<(u8, Vec<u8>)>) -> Vec<u8> {
        encode(&Packet { code, id: 7, auth: [9; 16], attrs })
    }

    #[test]
    fn a_packet_survives_encode_and_parse() {
        let p = Packet { code: 1, id: 3, auth: [5; 16], attrs: vec![(USER_NAME, b"ABCD2345".to_vec()), (CALLING_STATION_ID, b"AA:BB".to_vec())] };
        assert_eq!(parse(&encode(&p)), Some(p));
    }

    #[test]
    fn malformed_packets_are_refused() {
        assert_eq!(parse(&[1, 2, 0, 20]), None, "too short");
        let mut ok = request(1, vec![(USER_NAME, b"x".to_vec())]);
        let n = ok.len();
        assert!(parse(&ok).is_some());
        ok[n - 1 - 1] = 200; // an attribute that runs past the packet
        assert_eq!(parse(&ok), None);
        let mut lying = request(1, vec![]);
        lying[3] = 99; // longer than what arrived
        assert_eq!(parse(&lying), None);
        let mut zero = request(1, vec![(USER_NAME, b"x".to_vec())]);
        zero[21] = 0; // attribute length 0 would loop forever
        assert_eq!(parse(&zero), None);
    }

    fn signed_accounting(secret: &[u8]) -> Vec<u8> {
        let mut buf = request(ACCOUNTING_REQUEST, vec![(ACCT_STATUS_TYPE, 1u32.to_be_bytes().to_vec())]);
        let auth = request_authenticator(&buf, secret);
        buf[4..20].copy_from_slice(&auth);
        buf
    }

    #[test]
    fn accounting_needs_the_routers_secret() {
        let buf = signed_accounting(SECRET);
        assert!(accounting_is_genuine(&buf, SECRET));
        assert!(!accounting_is_genuine(&buf, b"another-secret-1234"));
        let mut tampered = buf.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(!accounting_is_genuine(&tampered, SECRET));
    }

    #[test]
    fn message_authenticator_is_checked_when_present() {
        let mut attrs = vec![(USER_NAME, b"ABCD2345".to_vec()), (MESSAGE_AUTHENTICATOR, vec![0; 16])];
        let mut buf = request(ACCESS_REQUEST, attrs.clone());
        let at = ma_offset(&buf).unwrap();
        let mac = message_authenticator(&buf, SECRET);
        buf[at..at + 16].copy_from_slice(&mac);
        assert!(access_request_is_genuine(&buf, SECRET));
        assert!(!access_request_is_genuine(&buf, b"another-secret-1234"));
        attrs.pop();
        assert!(access_request_is_genuine(&request(ACCESS_REQUEST, attrs), SECRET), "no Message-Authenticator to check");
    }

    #[test]
    fn a_reply_is_signed_so_the_router_accepts_it() {
        let req = parse(&request(ACCESS_REQUEST, vec![(USER_NAME, b"x".to_vec())])).unwrap();
        for with_ma in [false, true] {
            let out = reply(&req, ACCESS_ACCEPT, vec![(SESSION_TIMEOUT, 60u32.to_be_bytes().to_vec())], SECRET, with_ma);
            assert!(answer_is_genuine(&out, &req.auth, SECRET), "ma={with_ma}");
            assert_eq!(parse(&out).unwrap().number(SESSION_TIMEOUT), 60);
            assert!(!answer_is_genuine(&out, &req.auth, b"wrong-secret-123456"));
        }
    }

    #[test]
    fn mikrotik_attributes_are_vendor_specific() {
        let attrs = reply_attributes(json!({
            "Session-Timeout": 3600, "Acct-Interim-Interval": 300, "Mikrotik-Rate-Limit": "512k/2000k",
            "Mikrotik-Total-Limit": 705032704u64, "Mikrotik-Total-Limit-Gigawords": 1,
        }).as_object().unwrap());
        assert_eq!(attrs.len(), 5);
        let (kind, rate) = &attrs[2];
        assert_eq!(*kind, 26);
        assert_eq!(&rate[..4], &14988u32.to_be_bytes());
        assert_eq!(&rate[4..6], &[8, 12]);
        assert_eq!(&rate[6..], b"512k/2000k");
        assert_eq!(reply_attributes(json!({ "Reply-Message": "ABCD2345" }).as_object().unwrap()), vec![(REPLY_MESSAGE, b"ABCD2345".to_vec())]);
        assert!(reply_attributes(json!({ "Session-Timeout": 5_000_000_000u64 }).as_object().unwrap()).is_empty(), "does not fit 32 bits");
    }

    #[test]
    fn a_disconnect_request_is_signed_and_its_ack_checked() {
        let attrs = disconnect_attributes(json!({ "Acct-Session-Id": "81c0001", "User-Name": "ABCD2345" }).as_object().unwrap());
        let (buf, auth) = session_request(DISCONNECT_REQUEST, 4, attrs, SECRET);
        assert_eq!(parse(&buf).unwrap().code, DISCONNECT_REQUEST);
        assert!(accounting_is_genuine(&buf, SECRET), "same signing rule as accounting");
        let ack = reply(&parse(&buf).unwrap(), DISCONNECT_ACK, vec![], SECRET, false);
        assert!(answer_is_genuine(&ack, &auth, SECRET));
        assert!(!answer_is_genuine(&ack, &auth, b"wrong-secret-123456"));
    }

    #[test]
    fn new_limits_name_the_session_and_can_take_a_limit_away() {
        let map = json!({ "Acct-Session-Id": "81c0001", "Framed-IP-Address": "10.5.50.10", "Mikrotik-Rate-Limit": "0k/0k", "Mikrotik-Total-Limit": 0, "Session-Timeout": 0 });
        let attrs = [disconnect_attributes(map.as_object().unwrap()), reply_attributes(map.as_object().unwrap())].concat();
        let (buf, _) = session_request(COA_REQUEST, 4, attrs, SECRET);
        let sent = parse(&buf).unwrap();
        assert!(sent.code == 43 && accounting_is_genuine(&buf, SECRET));
        assert!(sent.attrs.contains(&(SESSION_TIMEOUT, vec![0; 4])) && sent.attrs.contains(&mikrotik(17, &[0; 4])) && sent.attrs.contains(&(FRAMED_IP, vec![10, 5, 50, 10])));
        let answer = |code, cause: u32| Packet { code, id: 1, auth: [0; 16], attrs: vec![(ERROR_CAUSE, cause.to_be_bytes().to_vec())] };
        assert!(limits_are_settled(&answer(COA_ACK, 0)) && limits_are_settled(&answer(45, 503)) && !limits_are_settled(&answer(45, 406)));
    }

    #[test]
    fn a_disconnect_carries_the_guests_address_and_only_a_missing_session_counts_as_off() {
        let attrs = disconnect_attributes(json!({ "Acct-Session-Id": "81c0001", "Framed-IP-Address": "10.5.50.10" }).as_object().unwrap());
        assert!(attrs.contains(&(FRAMED_IP, vec![10, 5, 50, 10])));
        let answer = |code, cause: u32| Packet { code, id: 1, auth: [0; 16], attrs: vec![(ERROR_CAUSE, cause.to_be_bytes().to_vec())] };
        assert!(guest_is_off(&answer(DISCONNECT_ACK, 0)));
        assert!(guest_is_off(&answer(DISCONNECT_NAK, 503)));
        assert!(!guest_is_off(&answer(DISCONNECT_NAK, 406)), "refused: the guest is still online");
    }
}
