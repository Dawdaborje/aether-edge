"""A pretend MikroTik for the lab: sends RADIUS the way RouterOS does and answers a Disconnect-Request. Standard library only."""
import hashlib, hmac, os, socket, struct, threading

ACCESS_REQUEST, ACCESS_ACCEPT, ACCESS_REJECT, ACCOUNTING_REQUEST, ACCOUNTING_RESPONSE = 1, 2, 3, 4, 5
DISCONNECT_REQUEST, DISCONNECT_ACK, DISCONNECT_NAK = 40, 41, 42
USER_NAME, USER_PASSWORD, NAS_IP, FRAMED_IP, CALLING_STATION, MESSAGE_AUTH = 1, 2, 4, 8, 31, 80
ACCT_STATUS, ACCT_INPUT, ACCT_OUTPUT, ACCT_SESSION = 40, 42, 43, 44
STATUS = {"Start": 1, "Stop": 2, "Interim-Update": 3}
MIKROTIK = {1: "Mikrotik-Recv-Limit", 2: "Mikrotik-Xmit-Limit", 3: "Mikrotik-Group", 8: "Mikrotik-Rate-Limit", 17: "Mikrotik-Total-Limit", 18: "Mikrotik-Total-Limit-Gigawords"}
NAMES = {1: "User-Name", 44: "Acct-Session-Id", 18: "Reply-Message", 27: "Session-Timeout", 85: "Acct-Interim-Interval"}


def md5(*parts):
    h = hashlib.md5()
    for p in parts:
        h.update(p)
    return h.digest()


def attr(t, v):
    return bytes([t, len(v) + 2]) + v


def packet(code, ident, auth, attrs):
    body = b"".join(attrs)
    return struct.pack("!BBH", code, ident, 20 + len(body)) + auth + body


def access_request(secret, user, mac="AA:BB:CC:00:00:01", ip="192.168.88.10", ident=1):
    auth = os.urandom(16)
    pw = b"x".ljust(16, b"\0")
    hidden = bytes(a ^ b for a, b in zip(pw, md5(secret, auth)))
    attrs = [attr(USER_NAME, user.encode()), attr(USER_PASSWORD, hidden), attr(CALLING_STATION, mac.encode()), attr(FRAMED_IP, socket.inet_aton(ip))]
    draft = packet(ACCESS_REQUEST, ident, auth, attrs + [attr(MESSAGE_AUTH, b"\0" * 16)])
    mac16 = hmac.new(secret, draft, "md5").digest()
    return packet(ACCESS_REQUEST, ident, auth, attrs + [attr(MESSAGE_AUTH, mac16)]), auth


def accounting_request(secret, status, user, session, mac="AA:BB:CC:00:00:01", ip="192.168.88.10", input_octets=0, output_octets=0, ident=1):
    attrs = [attr(ACCT_STATUS, struct.pack("!I", STATUS[status])), attr(USER_NAME, user.encode()), attr(ACCT_SESSION, session.encode()),
             attr(CALLING_STATION, mac.encode()), attr(FRAMED_IP, socket.inet_aton(ip)),
             attr(ACCT_INPUT, struct.pack("!I", input_octets)), attr(ACCT_OUTPUT, struct.pack("!I", output_octets))]
    zero = packet(ACCOUNTING_REQUEST, ident, b"\0" * 16, attrs)
    return packet(ACCOUNTING_REQUEST, ident, md5(zero, secret), attrs), md5(zero, secret)


def parse(buf):
    code, ident, length = struct.unpack("!BBH", buf[:4])
    out, at = {}, 20
    while at + 2 <= length:
        t, size = buf[at], buf[at + 1]
        value = buf[at + 2:at + size]
        if t == 26 and len(value) >= 6 and struct.unpack("!I", value[:4])[0] == 14988:
            sub = value[4:]
            out[MIKROTIK.get(sub[0], f"Mikrotik-{sub[0]}")] = sub[2:sub[1]]
        else:
            out[NAMES.get(t, t)] = value
        at += size
    return code, ident, buf[4:20], out


def genuine_reply(buf, request_auth, secret):
    length = struct.unpack("!H", buf[2:4])[0]
    return buf[4:20] == md5(buf[:4], request_auth, buf[20:length], secret)


def readable(attrs):
    return {k: (struct.unpack("!I", v)[0] if k in ("Session-Timeout", "Acct-Interim-Interval", "Mikrotik-Total-Limit", "Mikrotik-Total-Limit-Gigawords") else v.decode(errors="replace")) for k, v in attrs.items()}


class Router:
    """Talks to the edge from `ip`, the router's tunnel address, and answers disconnects on UDP 3799."""

    def __init__(self, ip, secret, server, auth_port=1812, acct_port=1813):
        self.ip, self.secret, self.server, self.ports = ip, secret.encode(), server, (auth_port, acct_port)
        self.disconnects = []
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._listener.bind((ip, 3799))
        threading.Thread(target=self._listen, daemon=True).start()

    def _ask(self, buf, port, request_auth, timeout=4):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((self.ip, 0))
        s.settimeout(timeout)
        s.sendto(buf, (self.server, port))
        try:
            answer, _ = s.recvfrom(4096)
        except socket.timeout:
            return None
        finally:
            s.close()
        assert genuine_reply(answer, request_auth, self.secret), "the reply was not signed with the router's secret"
        code, _, _, attrs = parse(answer)
        return code, readable(attrs)

    def login(self, user, **kw):
        buf, auth = access_request(self.secret, user, **kw)
        return self._ask(buf, self.ports[0], auth)

    def account(self, status, user, session, **kw):
        buf, auth = accounting_request(self.secret, status, user, session, **kw)
        return self._ask(buf, self.ports[1], auth)

    def _listen(self):
        while True:
            buf, src = self._listener.recvfrom(4096)
            code, ident, auth, attrs = parse(buf)
            if code != DISCONNECT_REQUEST or auth != md5(buf[:4], b"\0" * 16, buf[20:], self.secret):
                continue
            self.disconnects.append(readable(attrs))
            head = struct.pack("!BBH", DISCONNECT_ACK, ident, 20)
            self._listener.sendto(head + md5(head, auth, self.secret), src)
