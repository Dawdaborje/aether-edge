"""The whole NetOps path with a pretend router. Run through run.sh: it needs a private network namespace.

Starts Aether and aether-edge, makes a router and vouchers through NetOps' own functions, then plays the router:
login, accounting, a second device, a wrong code, an unknown sender, and a remote disconnect."""
import http.cookiejar, json, os, re, subprocess, sys, tempfile, time, urllib.error, urllib.request
sys.path.insert(0, os.path.dirname(__file__))
from fake_router import Router, ACCESS_ACCEPT, ACCESS_REJECT, ACCOUNTING_RESPONSE, access_request, parse

HERE = os.path.dirname(os.path.abspath(__file__))
EDGE = os.path.join(HERE, "..", "target", "release", "aether-edge")
PROJECT = os.environ["HALCYON_PROJECT"]
PW = os.environ["HALCYON_ADMIN_PASSWORD"]
B = "http://127.0.0.1:7890"
ORG = "main"
SERVER_IP = "10.88.0.1"
RUN = str(int(time.time()))
procs, results = [], []


def sh(cmd):
    subprocess.run(cmd, shell=True, check=True, capture_output=True)


def check(ok, what, detail=""):
    results.append(ok)
    print(("PASS " if ok else "FAIL ") + what + (f"   [{detail}]" if detail and not ok else ""), flush=True)


jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def api(method, path, body=None, headers=None):
    token = next((c.value for c in jar if c.name == "aether_csrf"), "")
    # cookiejar won't resend cookies to a bare IP host, so send them explicitly (keeps CSRF + session)
    cookie = "; ".join(f"{c.name}={c.value}" for c in jar)
    h = {"content-type": "application/json", "Origin": B, "X-CSRF-Token": token, **(headers or {})}
    if cookie:
        h["Cookie"] = cookie
    r = urllib.request.Request(B + path, method=method, data=None if body is None else json.dumps(body).encode(), headers=h)
    try:
        x = opener.open(r, timeout=30)
        text = x.read().decode()
        return x.status, (json.loads(text) if text else None)
    except urllib.error.HTTPError as e:
        text = e.read().decode()
        try:
            return e.code, json.loads(text)
        except ValueError:
            return e.code, text


def call(plugin, function, body=None):
    status, data = api("POST", f"/api/plugins/{plugin}/{function}", body or {})
    assert status == 200, f"{plugin}.{function} answered {status}: {data}"
    return data


def wait_for(what, test, seconds=40):
    end = time.time() + seconds
    while time.time() < end:
        try:
            got = test()
        except OSError:  # not listening yet
            got = None
        if got:
            return got
        time.sleep(1)
    raise SystemExit(f"timed out waiting for {what}")


try:
    # a private network: the edge makes its own tunnel, the router's address is on loopback
    sh("ip link set lo up")
    key_file = os.path.join(tempfile.mkdtemp(), "edge.key")
    sh(f"umask 077 && wg genkey > {key_file}")
    server_key = subprocess.run(f"wg pubkey < {key_file}", shell=True, capture_output=True, text=True).stdout.strip()
    router_key = subprocess.run("wg genkey | wg pubkey", shell=True, capture_output=True, text=True).stdout.strip()

    aether = subprocess.Popen(["aether", "-c", "aether.toml", "--serve", "-l", "info"], cwd=PROJECT, stdout=open("/tmp/lab-aether.log", "w"), stderr=subprocess.STDOUT)
    procs.append(aether)
    wait_for("Aether", lambda: api("GET", "/api/auth/me")[0] in (200, 401))
    status, _ = api("POST", "/api/auth/login", {"username": "admin", "password": PW})
    assert status == 200, "could not sign in"

    # hook secrets (shown once), NetOps settings, a profile, a router
    secrets = {}
    for hook in ("radius", "edge_state", "edge_report", "enrol"):
        status, made = api("POST", f"/api/ui/inbound/netops/{hook}/secret")
        assert status in (200, 201), f"hook {hook}: {status} {made}"
        secrets[hook] = made.get("secret") or made.get("token") or made.get("value")
        assert secrets[hook], f"no secret in {made}"
    for key, value in {"netops.server_public_key": server_key, "netops.endpoint_host": "192.0.2.10", "netops.endpoint_port": "51820",
                       "netops.enrol_url": f"https://wifi.example.test/api/hooks/{ORG}/netops/enrol", "netops.enrol_token": secrets["enrol"],
                       "netops.portal_host": "wifi.example.test"}.items():
        assert api("PUT", f"/api/settings/{key}", {"value": value})[0] == 200, key
    profile = call("netops", "add_profile", {"name": f"lab {RUN}", "duration_minutes": 60, "data_limit_mb": 100, "rate_up_kbps": 1000, "rate_down_kbps": 2000, "devices": 1})["id"]
    router = call("netops", "create_router", {"name": f"lab{RUN}", "location": "bench"})
    ROUTER_IP = router["tunnel_ip"]
    check(ROUTER_IP.startswith("10.88.") and ROUTER_IP != SERVER_IP, "a new router gets a tunnel address", ROUTER_IP)
    sh(f"ip addr add {ROUTER_IP}/32 dev lo")  # the pretend router lives at its tunnel address

    # the setup script, then the router "runs" it: reads its secret and enrol code, and enrols its key
    made_script = call("netops", "copy_setup_script", {"id": router["id"]})
    script = made_script.get("copy_text") or made_script.get("script")
    check("/radius add" in script and 'login-by' in script and "halcyon" in script, "the setup script is made from NetOps settings")
    secret = re.search(r'secret="([A-Za-z0-9]+)"', script).group(1)
    code = re.search(r'\\"code\\":\\"([A-Za-z0-9]+)\\"', script).group(1)
    status, _ = api("POST", f"/api/hooks/{ORG}/netops/enrol", {"router": router["id"], "code": code, "public_key": router_key}, {"x-netops-enrol": secrets["enrol"]})
    check(status == 200, "the router enrols its WireGuard key", status)
    status, _ = api("POST", f"/api/hooks/{ORG}/netops/enrol", {"router": router["id"], "code": code, "public_key": router_key}, {"x-netops-enrol": secrets["enrol"]})
    check(status != 200, "the same enrol code cannot be used twice", status)

    made = call("netops", "issue_batch", {"profile": profile, "quantity": 3})
    codes = [v["code"].replace("-", "") for v in call("netops", "list_batch", {"reference": made["reference"]})["rows"]]
    check(len(codes) == 3, "three vouchers are made", codes)

    # the edge, with the secrets the administrator made
    conf = tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False)
    conf.write(f'aether_url = "{B}"\norganization = "{ORG}"\nradius_token = "{secrets["radius"]}"\nedge_state_token = "{secrets["edge_state"]}"\n'
               f'edge_report_token = "{secrets["edge_report"]}"\nwg_interface = "wg-netops"\nlisten_ip = "{SERVER_IP}"\nstate_dir = "{tempfile.mkdtemp()}"\npoll_secs = 2\n')
    conf.close()
    os.chmod(conf.name, 0o600)
    edge = subprocess.Popen([EDGE, conf.name, "--key", key_file], stdout=open("/tmp/lab-edge.log", "w"), stderr=subprocess.STDOUT)
    procs.append(edge)
    peers = wait_for("the edge to add the router as a WireGuard peer", lambda: router_key in subprocess.run("wg show wg-netops peers", shell=True, capture_output=True, text=True).stdout)
    check(bool(peers), "the edge adds the enrolled router as a WireGuard peer")

    r = Router(ROUTER_IP, secret, SERVER_IP)
    time.sleep(3)  # the first poll fills the client table
    one, two, spare = codes

    got = r.login(one)
    check(got and got[0] == ACCESS_ACCEPT, "a good code is accepted", got)
    attrs = got[1] if got else {}
    check(attrs.get("Session-Timeout") == 3600 and attrs.get("Mikrotik-Rate-Limit") == "1000k/2000k" and attrs.get("Mikrotik-Total-Limit") == 100_000_000,
          "the reply carries time, rate and data limits", attrs)
    got = r.login("ZZZZZZZZ")
    check(got and got[0] == ACCESS_REJECT, "a wrong code is rejected", got)
    got = r.login(one, mac="AA:BB:CC:00:00:02")
    check(got and got[0] == ACCESS_ACCEPT, "the same code from a second device is accepted while its first session has not started", got)

    got = r.account("Start", one, "sess-1")
    check(got and got[0] == ACCOUNTING_RESPONSE, "accounting Start is answered", got)
    got = r.account("Interim-Update", one, "sess-1", input_octets=1_000_000, output_octets=4_000_000)
    check(got and got[0] == ACCOUNTING_RESPONSE, "accounting Interim-Update is answered", got)
    rows = wait_for("the session", lambda: call("netops", "list_sessions", {})["rows"])
    check(any(s.get("open") for s in rows), "the session shows in NetOps", rows)
    used = [v for v in call("netops", "list_batch", {"reference": made["reference"]})["rows"] if v["code"].replace("-", "") == one][0]
    check(used["bytes_used"] == 5_000_000, "the data the router reports is counted", used["bytes_used"])
    got = r.login(one, mac="AA:BB:CC:00:00:02")
    check(got and got[0] == ACCESS_REJECT, "a second device is refused while the first is online (devices = 1)", got)

    # disconnect from NetOps: the edge sends a Disconnect-Request to the router
    voucher_id = used["id"]
    call("netops", "disconnect_voucher", {"id": voucher_id})
    wait_for("the Disconnect-Request", lambda: r.disconnects, 30)
    check(r.disconnects and r.disconnects[0].get("Acct-Session-Id") == "sess-1", "NetOps disconnects the guest through the edge", r.disconnects)
    got = r.login(one)
    check(got and got[0] == ACCESS_REJECT, "a disabled code is rejected afterwards", got)
    r.account("Stop", one, "sess-1", input_octets=1_000_000, output_octets=4_000_000)

    # an address that is not a router gets silence
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((SERVER_IP, 0))
    s.settimeout(2)
    buf, _ = access_request(secret.encode(), spare)
    s.sendto(buf, (SERVER_IP, 1812))
    try:
        s.recvfrom(100)
        check(False, "an unknown sender is ignored")
    except socket.timeout:
        check(True, "an unknown sender is ignored")
except BaseException:
    import traceback
    traceback.print_exc()
    results.append(False)
finally:
    for p in procs:
        p.terminate()
    print(f"\n{sum(results)} of {len(results)} checks passed")
    sys.exit(0 if results and all(results) else 1)
