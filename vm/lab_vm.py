#!/usr/bin/env python3
"""End-to-end RouterOS-VM lab for the Halcyon/NetOps guest flow. Rootless: run as
    unshare -Urn python3 lab_vm.py
Inside one net namespace it stands up: vmtest Aether (:7893), the WAN bridge + the edge's
WireGuard tunnel, a real MikroTik CHR under QEMU/KVM (provisioned with the NetOps setup
script), and a virtual client on the hotspot LAN that goes through the captive portal with a
voucher. Prints PASS/FAIL per layer. Needs: setup.rsc, edge.toml, edge.key, lab-facts.json (run provision.py first).

Topology (all in the netns):
  brwan 198.51.100.1/24  --tapwan-->  CHR ether1 (WAN 198.51.100.2)
  edge: wg-netops 10.88.0.1/16, wg :51820 on brwan ; RADIUS on the tunnel
  brlan (L2) --taplan--> CHR ether2 (hotspot GW 10.5.50.1/24) ; --vcli--> client netns (10.5.50.50)
"""
import http.cookiejar, http.server, json, os, re, socket, subprocess, sys, threading, time, urllib.error, urllib.request
import pexpect

HERE = os.path.dirname(os.path.abspath(__file__))
DISK = os.path.join(HERE, "disk.qcow2")
FACTS = json.load(open(os.path.join(HERE, "lab-facts.json")))
SETUP_RSC = os.path.join(HERE, "setup.rsc")
B = "http://127.0.0.1:7893"
ORG = "main"
PW = os.environ["HALCYON_ADMIN_PASSWORD"]
EDGE_BIN = os.path.join(HERE, "..", "target", "release", "aether-edge")
AETHER_BIN = os.path.join(HERE, "..", "..", "aether", "target", "release", "aether")
AETHER_CFG = os.path.join(HERE, "..", "..", "projects", "vmtest", "aether.toml")
LOGDIR = os.path.join(HERE, "run-logs"); os.makedirs(LOGDIR, exist_ok=True)

WAN_HOST, WAN_ROUTER = "198.51.100.1", "198.51.100.2"
LAN_GW, LAN_CLIENT = "10.5.50.1", "10.5.50.50"
PORTAL_HOST = "portal.lab.test"            # hostname for the portal/enrol, so HTTPS SNI + cert verify are realistic
CERT = os.path.join(LOGDIR, "cert.pem"); KEY = os.path.join(LOGDIR, "key.pem")
RPW = "Lab12345"  # admin password we set over serial so SSH works
SSH_OPTS = ["-F", "/dev/null", "-oStrictHostKeyChecking=no", "-oUserKnownHostsFile=/dev/null", "-oHostKeyAlgorithms=+ssh-rsa",
            "-oPubkeyAuthentication=no", "-oConnectTimeout=10", "-oLogLevel=ERROR"]
SSH_ENV = {**os.environ, "HOME": os.path.join(LOGDIR, "sshhome")}  # empty HOME: dodge the userns-unmapped ~/.ssh owner check
os.makedirs(SSH_ENV["HOME"], exist_ok=True)
procs, results = [], []


def ssh_cmd(cmd, timeout=40, tries=4):
    """Run a RouterOS command (or several joined by ';') over SSH exec (no console line-wrap).
    Retries the whole login on a racy 'Permission denied' reprompt. Returns the command output."""
    for attempt in range(tries):
        c = pexpect.spawn("ssh", [*SSH_OPTS, f"admin@{WAN_ROUTER}", cmd], timeout=timeout,
                          encoding="utf-8", codec_errors="replace", env=SSH_ENV)
        try:
            denied = False
            for _ in range(4):
                i = c.expect([r"[Pp]assword:", pexpect.EOF, pexpect.TIMEOUT])
                if i == 0:
                    time.sleep(0.25); c.sendline(RPW)
                    j = c.expect([r"Permission denied", r"[Pp]assword:", pexpect.EOF, pexpect.TIMEOUT])
                    if j in (0, 1):
                        denied = True; continue   # reprompt -> try password again on this connection
                    return c.before or ""         # EOF/clean
                else:
                    return c.before or ""          # no password prompt (e.g. key) -> done
            if denied:
                try: c.close()
                except Exception: pass
                time.sleep(1.0); continue           # fresh connection
        finally:
            try: c.close()
            except Exception: pass
    return ""


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"cmd failed: {cmd}\n{r.stderr}")
    return r.stdout.strip()


def nss(pid, cmd, check=True):  # run in a child netns
    return sh(f"nsenter -t {pid} -n {cmd}", check=check)


def ok(cond, what, detail=""):
    results.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + what + (f"   [{detail}]" if detail else ""), flush=True)
    return bool(cond)


def log(msg): print(f"\n### {msg}", flush=True)


# ---- Aether API (for enrol token + session verification) ----
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def api(method, path, body=None, headers=None):
    tok = next((c.value for c in jar if c.name == "aether_csrf"), "")
    cookie = "; ".join(f"{c.name}={c.value}" for c in jar)
    h = {"content-type": "application/json", "Origin": B, "X-CSRF-Token": tok, **(headers or {})}
    if cookie: h["Cookie"] = cookie
    r = urllib.request.Request(B + path, method=method, data=None if body is None else json.dumps(body).encode(), headers=h)
    try:
        x = opener.open(r, timeout=30); t = x.read().decode(); return x.status, (json.loads(t) if t else None)
    except urllib.error.HTTPError as e:
        t = e.read().decode()
        try: return e.code, json.loads(t)
        except ValueError: return e.code, t


def call(plugin, fn, body=None):
    s, d = api("POST", f"/api/plugins/{plugin}/{fn}", body or {})
    assert s == 200, f"{plugin}.{fn} -> {s}: {d}"
    return d


def wait(what, test, seconds=60, every=1.0):
    end = time.time() + seconds
    while time.time() < end:
        try:
            g = test()
        except Exception:
            g = None
        if g: return g
        time.sleep(every)
    return None


def serve_rsc():
    """Serve setup.rsc and cert.pem on WAN_HOST:8080 so RouterOS can /tool fetch them."""
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            path = {"/setup.rsc": SETUP_RSC, "/cert.pem": CERT}.get(self.path)
            if not path or not os.path.exists(path):
                self.send_response(404); self.end_headers(); return
            data = open(path, "rb").read()
            self.send_response(200); self.send_header("content-type", "text/plain")
            self.send_header("content-length", str(len(data))); self.end_headers(); self.wfile.write(data)
        def log_message(self, *_): pass
    srv = http.server.ThreadingHTTPServer((WAN_HOST, 8080), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def boot_router():
    """Boot CHR with two tap NICs; drive first-boot + base config + import setup.rsc over the console.
    Returns the pexpect child and the router's WireGuard public key."""
    PROMPT = r"\[admin@[^\]]*\]\s*>"
    # fresh overlay every run so first boot is pristine (empty admin password)
    sh(f'qemu-img create -f qcow2 -b "{os.path.join(HERE, "image", "chr-7.25.3.img")}" -F raw "{DISK}"')
    net = ["-netdev", "tap,id=n1,ifname=tapwan,script=no,downscript=no", "-device", "virtio-net,netdev=n1,mac=52:54:00:00:01:01",
           "-netdev", "tap,id=n2,ifname=taplan,script=no,downscript=no", "-device", "virtio-net,netdev=n2,mac=52:54:00:00:01:02"]
    qemu = ["qemu-system-x86_64", "-enable-kvm", "-m", "320", "-smp", "1",
            "-drive", f"file={DISK},format=qcow2,if=virtio", "-display", "none", "-nographic", *net]
    print("QEMU:", " ".join(qemu), flush=True)
    c = pexpect.spawn(qemu[0], qemu[1:], timeout=180, encoding="utf-8", codec_errors="replace")
    c.setwinsize(80, 400)  # wide pty: stop RouterOS wrapping/mangling long command lines
    c.logfile_read = open(os.path.join(LOGDIR, "router-console.log"), "w")
    c.expect(r"MikroTik Login:|CHR Login:|Login:", timeout=180)
    c.sendline("admin"); c.expect(r"[Pp]assword:"); c.sendline("")
    # first boot: license? -> n ; change password -> skip with Ctrl-C (keep blank). Re-login if it bounces back.
    for _ in range(8):
        i = c.expect([r"software license\?.*\]:", r"Change your password.*\)", PROMPT, r"Login:", pexpect.TIMEOUT], timeout=60)
        if i == 0: c.sendline("n")
        elif i == 1: c.sendcontrol("c")      # skip password change -> stays blank
        elif i == 2: break
        elif i == 3: c.sendline("admin"); c.expect(r"[Pp]assword:"); c.sendline("")
        else: break
    c.sendline(""); c.expect(PROMPT, timeout=20)  # settle at the shell prompt

    def run(cmd, timeout=30):
        c.sendline(cmd); c.expect(PROMPT, timeout=timeout)
        return c.before

    # Serial only handles SHORT commands (the raw serial console wraps/mangles long lines at ~80 cols).
    # Just enough to make SSH reachable; everything else is driven over SSH (clean exec channel).
    log("router: minimal serial base (admin password, SSH, WAN IP)")
    run(f"/user set admin password={RPW}")
    run("/ip service set ssh disabled=no")
    run(f"/ip address add address={WAN_ROUTER}/24 interface=ether1")
    return c


def main():
    srv = serve_rsc()
    log("1) network namespace: lo, WAN bridge, LAN bridge, taps")
    sh("ip link set lo up")
    sh(f"ip link add brwan type bridge && ip addr add {WAN_HOST}/24 dev brwan && ip link set brwan up")
    sh("ip link add brlan type bridge && ip link set brlan up")
    for tap, br in (("tapwan", "brwan"), ("taplan", "brlan")):
        sh(f"ip tuntap add {tap} mode tap && ip link set {tap} master {br} && ip link set {tap} up")
    # client netns via a holder process
    holder = subprocess.Popen(["unshare", "-n", "sleep", "7200"]); procs.append(holder); time.sleep(0.5)
    sh(f"ip link add vcli type veth peer name vbr && ip link set vbr master brlan && ip link set vbr up")
    sh(f"ip link set vcli netns {holder.pid}")
    nss(holder.pid, "ip link set lo up")
    nss(holder.pid, "ip link set vcli up")
    ok(True, "netns + bridges + taps + client veth are up")

    # TLS front + DNS for the hostname portal/enrol (so the HTTPS auto-enrol and branded portal are realistic)
    # self-signed, marked CA:TRUE so RouterOS will accept it as a trust anchor for check-certificate=yes
    sh(f'openssl req -x509 -newkey rsa:2048 -nodes -keyout "{KEY}" -out "{CERT}" -days 7 '
       f'-subj "/CN={PORTAL_HOST}" -addext "subjectAltName=DNS:{PORTAL_HOST}" '
       f'-addext "basicConstraints=critical,CA:TRUE"')
    # DNS is done with a RouterOS static entry (below) rather than a daemon; just the TLS front here.
    procs.append(subprocess.Popen(["socat", f"OPENSSL-LISTEN:443,cert={CERT},key={KEY},verify=0,reuseaddr,fork", "TCP:127.0.0.1:7893"],
                                  stdout=open(os.path.join(LOGDIR, "socat.log"), "w"), stderr=subprocess.STDOUT))
    ok(True, "TLS front (socat :443 -> Aether) up")

    log("2) start vmtest Aether on 0.0.0.0:7893 (DB already provisioned)")
    alog = open(os.path.join(LOGDIR, "aether.log"), "w")
    procs.append(subprocess.Popen([AETHER_BIN, "-c", AETHER_CFG, "--http-port", "7893", "--serve", "0.0.0.0:7893", "-l", "info"],
                                  stdout=alog, stderr=subprocess.STDOUT))
    ok(wait("Aether :7893", lambda: api("GET", "/api/auth/me")[0] in (200, 401), 90), "Aether is up")
    s, _ = api("POST", "/api/auth/login", {"username": "admin", "password": PW}); api("GET", "/api/auth/me")
    ok(s == 200, "admin signs in")
    s, d = api("GET", "/api/settings/netops.enrol_token")
    enrol_token = (d or {}).get("value") if isinstance(d, dict) else None
    ok(bool(enrol_token), "read the enrol token", "" if enrol_token else str(d))

    # Runtime provisioning so the lab is repeatable: a fresh router (fresh one-time enrol code) and a
    # fresh setup script + vouchers each run. Reuses the settings / hook secrets / edge key from provision.py.
    log("2b) point portal/enrol at the hostname, then mint a fresh router + setup script + vouchers")
    api("PUT", "/api/settings/netops.portal_host", {"value": PORTAL_HOST})
    api("PUT", "/api/settings/netops.enrol_url", {"value": f"https://{PORTAL_HOST}/api/hooks/{ORG}/netops/enrol"})
    router = call("netops", "create_router", {"name": f"vmrun{int(time.time()) % 100000}", "location": "qemu"})
    FACTS["router_id"], FACTS["tunnel_ip"] = router["id"], router["tunnel_ip"]
    made = call("netops", "copy_setup_script", {"id": router["id"]})
    open(SETUP_RSC, "w").write(made.get("copy_text") or made.get("script"))
    # Issue the batch THROUGH Halcyon (plan -> make_batch_request -> make_batch job issues in NetOps with
    # reference batch:<batch_sale key>), so a Halcyon batch_sale exists for the voucher_used -> payment path.
    FACTS["price"] = 100
    plan = call("halcyon", "add_plan", {"name": f"Lab {int(time.time()) % 100000}", "price": FACTS["price"], "profile": FACTS["profile"]})
    FACTS["plan"] = plan["id"]
    bresp = call("halcyon", "make_batch_request", {"plan": plan["id"], "quantity": 5})
    FACTS["batch"] = bresp["id"]
    codes = wait("batch codes (make_batch job)",
                 lambda: (lambda r: r.get("rows") if r.get("status") == "ready" else None)(call("halcyon", "batch_codes", {"id": bresp["id"]})), 60)
    FACTS["vouchers"] = [row["code"] for row in (codes or [])]
    ok(FACTS["vouchers"] and FACTS["tunnel_ip"].startswith("10.88."),
       "fresh router + script + Halcyon-issued vouchers", f"router {FACTS['tunnel_ip']}, {len(FACTS['vouchers'])} vouchers")

    log("3) boot the CHR VM; serial base; then provision over SSH")
    child = boot_router()
    procs.append(("pexpect", child))
    ok(wait("router SSH", lambda: "name:" in ssh_cmd("/system identity print"), 60), "router reachable over SSH on the WAN")
    log("router: hotspot base config over SSH (bridge, DHCP, hotspot login-by=http-pap, NAT)")
    base = " ; ".join([
        "/interface bridge add name=hsbr",
        "/interface bridge port add bridge=hsbr interface=ether2",
        f"/ip address add address={LAN_GW}/24 interface=hsbr",
        "/ip pool add name=hspool ranges=10.5.50.10-10.5.50.100",
        "/ip dhcp-server add name=hsdhcp interface=hsbr address-pool=hspool lease-time=1h disabled=no",
        f"/ip dhcp-server network add address=10.5.50.0/24 gateway={LAN_GW} dns-server={LAN_GW}",
        "/ip dns set allow-remote-requests=yes",
        f"/ip dns static add name={PORTAL_HOST} address={WAN_HOST}",
        "/ip hotspot profile set [find name=default] login-by=http-pap html-directory=hotspot",
        "/ip hotspot add name=hs interface=hsbr address-pool=hspool profile=default idle-timeout=none keepalive-timeout=none disabled=no",
        "/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1",
    ])
    print(ssh_cmd(base, timeout=60)[-300:], flush=True)
    # import + trust the lab CA so the router's HTTPS auto-enrol (check-certificate=yes) can verify portal.lab.test
    log("router: import + trust the lab TLS cert (for HTTPS auto-enrol / portal)")
    ssh_cmd(f'/tool fetch url="http://{WAN_HOST}:8080/cert.pem" mode=http dst-path=lab-ca.pem', timeout=30)
    print("cert import:", ssh_cmd('/certificate import file-name=lab-ca.pem passphrase=""', timeout=30).strip()[-200:], flush=True)
    ssh_cmd(f'/certificate set [find where common-name="{PORTAL_HOST}"] trusted=yes', timeout=20)
    log("router: fetch + import setup.rsc over SSH (auto-enrol fires here, over HTTPS)")
    ssh_cmd(f'/tool fetch url="http://{WAN_HOST}:8080/setup.rsc" mode=http dst-path=setup.rsc', timeout=40)
    imp = ssh_cmd("/import file-name=setup.rsc", timeout=120)
    print("---- import output tail ----\n", imp[-600:], flush=True)
    pub = ssh_cmd(":put [/interface wireguard get [find name=halcyon] public-key]")
    m = re.search(r"[A-Za-z0-9+/]{42,43}=", pub); pub = m.group(0) if m else ""
    ok(bool(pub), "RouterOS accepted the setup script; got its WireGuard key", pub or imp[-200:])
    # diagnostics for the HTTPS path (DNS resolve, TLS-verify vs reach) — explains any auto-enrol/portal failure
    print("DIAG resolve:", ssh_cmd(f':put [:resolve "{PORTAL_HOST}"]').strip()[-120:], flush=True)
    print("DIAG https verify=yes:", ssh_cmd(f'/tool fetch url="https://{PORTAL_HOST}/" check-certificate=yes output=none', timeout=25).strip()[-160:], flush=True)
    print("DIAG https verify=no :", ssh_cmd(f'/tool fetch url="https://{PORTAL_HOST}/" check-certificate=no output=none', timeout=25).strip()[-160:], flush=True)
    rad = ssh_cmd("/radius print detail where comment=halcyon")
    ok("10.88.0.1" in rad, "RADIUS client points at the edge (10.88.0.1)")
    hs = ssh_cmd("/ip hotspot print")
    ok("hs" in hs and "hsbr" in hs, "hotspot server exists on the LAN bridge")

    log("4) HTTPS auto-enrol (router fetched the enrol hook with check-certificate=yes)")
    enrol_lines = "\n".join(l for l in imp.splitlines() if "halcyon" in l.lower())
    auto = "sent to NetOps" in imp
    ok(auto, "the router auto-enrolled its key over HTTPS (check-certificate=yes, trusted lab cert)",
       enrol_lines[-200:] or imp[-200:])
    if not auto:
        # fall back to manual enrol so the downstream stages still run (and so we learn where HTTPS broke)
        code = re.search(r'\\"code\\":\\"([A-Za-z0-9]+)\\"', open(SETUP_RSC).read())
        code = code.group(1) if code else None
        s, d = api("POST", f"/api/hooks/{ORG}/netops/enrol", {"router": FACTS["router_id"], "code": code, "public_key": pub},
                   {"x-netops-enrol": enrol_token})
        print(f"manual-enrol fallback: {s} {d}", flush=True)

    log("5) start the edge; it makes wg-netops and adds the router as a peer")
    elog = open(os.path.join(LOGDIR, "edge.log"), "w")
    procs.append(subprocess.Popen([os.path.abspath(EDGE_BIN), os.path.join(HERE, "edge.toml"), "--key", os.path.join(HERE, "edge.key")],
                                  stdout=elog, stderr=subprocess.STDOUT))
    ok(bool(pub) and wait("edge peer", lambda: pub in sh("wg show wg-netops peers 2>/dev/null || true"), 40), "edge added the router as a WireGuard peer")

    log("6) WireGuard handshake + RADIUS reachability over the tunnel")
    hsk = wait("handshake", lambda: ("latest handshake" in sh("wg show wg-netops 2>/dev/null || true")), 40)
    ok(hsk, "edge shows a WireGuard handshake with the router")
    # ICMP to 10.88.0.1 is firewalled off by the edge ("routers reach RADIUS and nothing else"); the
    # tunnel's RADIUS path is proven below in stage 8 when the voucher actually authenticates.
    def peer_rx():  # `wg show <if> transfer` is tab-separated: pubkey, rx_bytes, tx_bytes
        for ln in sh("wg show wg-netops transfer", check=False).splitlines():
            f = ln.split()
            if len(f) >= 3 and f[0] == pub:
                return int(f[1])
        return 0
    ok(wait("tunnel rx", lambda: peer_rx() > 0, 30), "the edge received traffic from the router over the tunnel", f"rx={peer_rx()} bytes")

    log("7) virtual client: static IP on the hotspot LAN")
    nss(holder.pid, f"ip addr add {LAN_CLIENT}/24 dev vcli", check=False)
    nss(holder.pid, f"ip route add default via {LAN_GW}", check=False)
    time.sleep(2)
    # unauth request should be intercepted/redirected by the hotspot
    red = nss(holder.pid, "curl -s -m 8 -o /dev/null -w '%{http_code} %{redirect_url}' http://1.1.1.1/ || true", check=False)
    ok("10.5.50.1" in red or "302" in red or "login" in red.lower(), "hotspot intercepts the unauthenticated client", red)
    # the router's login page should send guests to the HTTPS branded portal
    lp = nss(holder.pid, f"curl -s -m 8 http://{LAN_GW}/login || true", check=False)
    ok(f"https://{PORTAL_HOST}/web/portal" in lp, "the hotspot login page points guests at the HTTPS portal",
       f"https://{PORTAL_HOST}/web/portal present: {('https://' + PORTAL_HOST + '/web/portal') in lp}")
    # pre-auth, the guest must reach the branded portal over HTTPS: walled-garden SNI match + trusted TLS
    ph = nss(holder.pid, f"curl -s -L -m 12 -o /dev/null -w '%{{http_code}}' --resolve {PORTAL_HOST}:443:{WAN_HOST} "
             f"--cacert {CERT} https://{PORTAL_HOST}/web/portal || true", check=False)
    ok(ph.strip().endswith("200"), "guest reaches the branded HTTPS portal pre-auth (walled-garden SNI + valid TLS)", ph)

    log("8) submit a voucher to the router's hotspot login -> RADIUS -> authenticated")
    code1 = FACTS["vouchers"][0].replace("-", "")
    login = nss(holder.pid, f"curl -s -m 12 'http://{LAN_GW}/login' --data 'username={code1}&password={code1}&dst=http://1.1.1.1/' || true", check=False)
    time.sleep(2)
    active = ssh_cmd("/ip hotspot active print detail")
    ok(code1 in active and LAN_CLIENT in active, "the voucher authenticates: an active hotspot session for our client exists", active[-200:].replace("\n", " "))
    # reply attributes applied to the real session (24h profile, 500 MB)
    ok("session-time-left=23h" in active and "limit-bytes-total=500000000" in active,
       "RADIUS reply attributes applied (time limit + 500 MB data cap)", active[-200:].replace("\n", " "))
    # after auth the client leaves the walled garden (no real upstream in the lab -> 000 is expected, informational)
    thru = nss(holder.pid, "curl -s -m 8 -o /dev/null -w '%{http_code}' http://1.1.1.1/ || true", check=False)
    print("post-auth fetch code (000 = no upstream internet in the netns, expected):", thru, flush=True)
    # the session is reported to NetOps for OUR voucher/client
    found = wait("NetOps session", lambda: (lambda r: r and (code1 in json.dumps(r) or LAN_CLIENT in json.dumps(r)))(
        (api("POST", "/api/plugins/netops/list_sessions", {})[1] or {}).get("rows")), 45)
    ok(found, "our session is reported back to NetOps", json.dumps(found)[:200] if found else "not found")

    log("9) netops.voucher_used -> Halcyon records the printed-batch sale once (counter, plan price)")
    # The payment carries the voucher code; match ours (dashes ignored). vmtest DB persists, so match, don't count-all.
    used_pay = lambda: [p for p in call("halcyon", "list_payments", {"q": "used:", "limit": 200})["rows"]
                        if str(p.get("code", "")).replace("-", "") == code1]
    pays = wait("Halcyon payment (voucher_used event)", lambda: used_pay() or None, 30) or []
    ok(len(pays) == 1, "first use of a printed-batch voucher creates exactly one counter payment", f"{len(pays)} payment(s)")
    p0 = pays[0] if pays else {}
    ok(p0.get("channel") == "counter" and int(p0.get("amount", 0)) == FACTS["price"] and p0.get("status") == "paid",
       "the recorded sale is a counter payment at the plan's price", f"channel={p0.get('channel')} amount={p0.get('amount')} status={p0.get('status')}")
    # Reconnect: force a second RADIUS auth of the same (now-used) voucher -> no first-use transition -> no 2nd emit/payment
    ssh_cmd(f'/ip hotspot active remove [find user="{code1}"]', timeout=20)
    time.sleep(1)
    nss(holder.pid, f"curl -s -m 12 'http://{LAN_GW}/login' --data 'username={code1}&password={code1}&dst=http://1.1.1.1/' || true", check=False)
    time.sleep(3)
    ok(len(used_pay()) == 1, "reusing the voucher on reconnect does NOT create a second payment (emitted once, idempotent)", f"{len(used_pay())} payment(s)")

    log("evidence -> run-logs/evidence.txt")
    with open(os.path.join(LOGDIR, "evidence.txt"), "w") as ev:
        ev.write("== edge: wg show wg-netops ==\n" + sh("wg show wg-netops", check=False) + "\n\n")
        ev.write("== router: wireguard peers ==\n" + ssh_cmd("/interface wireguard peers print detail") + "\n\n")
        ev.write("== router: hotspot active ==\n" + active + "\n\n")
        ev.write("== router: radius ==\n" + rad + "\n\n")
        ev.write("== client: captive redirect ==\n" + red + "\n")
    print("evidence written", flush=True)


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        import traceback; traceback.print_exc()
        try: print("wg:", sh("wg show wg-netops 2>/dev/null || true"))
        except Exception: pass
    finally:
        print(f"\n==== {sum(results)}/{len(results)} checks passed ====", flush=True)
        for p in procs:
            try:
                if isinstance(p, tuple): p[1].sendcontrol("a"); p[1].send("x")
                else: p.terminate()
            except Exception: pass
        time.sleep(2)
        for p in procs:
            try:
                if not isinstance(p, tuple) and p.poll() is None: p.kill()
            except Exception: pass
        sys.exit(0 if results and all(results) else 1)
