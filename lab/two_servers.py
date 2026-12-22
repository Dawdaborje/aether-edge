"""The edge on its own server: three separate networks (edge, Aether, a router) with real WireGuard and firewall rules.
No root, no password, no real Aether; about 20 seconds. Build first, then: unshare -Urn python3 lab/two_servers.py"""
import http.server, json, os, socket, subprocess, sys, tempfile, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fake_router import Router, ACCESS_ACCEPT

EDGE = os.path.join(HERE, "..", "target", "release", "aether-edge")
SECRET, T = "abcdefghijklmnop1234", tempfile.mkdtemp()
LOG, CONF = f"{T}/calls.log", f"{T}/edge.toml"


def aether():
    """Stands in for Aether: one router, every code good. Writes down where each call came from."""
    class Hook(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["content-length"]))
            with open(sys.argv[2], "a") as f:
                f.write(f"{self.client_address[0]} {self.path.rsplit('/', 1)[1]}\n")
            answer = {"routers": [{"tunnel_ip": "10.88.0.2", "public_key": sys.argv[3], "radius_secret": SECRET}]} if self.path.endswith("edge_state") \
                else {"accept": True, "attributes": {"Session-Timeout": 600}} if self.path.endswith("radius") else {"ok": True}
            text = json.dumps(answer).encode()
            self.send_response(200); self.send_header("content-type", "application/json"); self.send_header("content-length", str(len(text))); self.end_headers()
            self.wfile.write(text)
        def log_message(self, *_): pass
    http.server.ThreadingHTTPServer(("0.0.0.0", 8081), Hook).serve_forever()


def reach(host, port):
    try:
        socket.create_connection((host, port), 2).close()
        return True
    except OSError:
        return False


if sys.argv[1:2] == ["aether"]:
    aether()
if sys.argv[1:2] == ["router"]:
    got = Router("10.88.0.2", SECRET, "10.88.0.1").login("ABCD2345")
    print(json.dumps({"login": got and got[0] == ACCESS_ACCEPT and got[1].get("Session-Timeout") == 600,
                      "tunnel_port": reach("10.88.0.1", 9999), "plain_port": reach("198.51.100.1", 9999)}))
    sys.exit()

procs, results = [], []
def sh(cmd): return subprocess.run(cmd, shell=True, check=True, capture_output=True, text=True).stdout.strip()
def start(*cmd, **kw): procs.append(subprocess.Popen(cmd, **kw)); return procs[-1]
def check(ok, what): results.append(bool(ok)); print(("PASS " if ok else "FAIL ") + what, flush=True)
def calls(start=0): return open(LOG).read().splitlines()[start:]
def wait(test, seconds=15):
    end = time.time() + seconds
    while time.time() < end:
        if test(): return True
        time.sleep(.3)
    return False

try:
    key = {}
    for who in ("edge", "up_edge", "up_aether", "router"):
        sh(f"umask 077; wg genkey > {T}/{who}")
        key[who] = sh(f"wg pubkey < {T}/{who}")
    other = [start("unshare", "-n", "sleep", "300").pid for _ in range(2)]
    time.sleep(.5)
    inside = lambda n, cmd: f"nsenter -t {other[n]} -n {cmd}"
    sh("ip link set lo up")
    for n, (mine, theirs) in enumerate([("192.0.2.2", "192.0.2.1"), ("198.51.100.1", "198.51.100.2")]):
        sh(f"ip link add v{n} type veth peer name p{n} && ip link set p{n} netns {other[n]} && ip addr add {mine}/24 dev v{n} && ip link set v{n} up")
        sh(inside(n, f"sh -c 'ip link set lo up; ip addr add {theirs}/24 dev p{n}; ip link set p{n} up'"))
    sh("ip route add default via 192.0.2.1")  # the internet, so a call that misses the tunnel really would arrive
    uplink = "ip link add dev wg-aether type wireguard && wg set wg-aether listen-port 51821 private-key {k} peer {p} allowed-ips {a}/32 endpoint {e}:51821 && ip addr add {m}/24 dev wg-aether && ip link set wg-aether up"
    sh(uplink.format(k=f"{T}/up_edge", p=key["up_aether"], a="10.87.0.1", e="192.0.2.1", m="10.87.0.2"))
    sh(inside(0, "sh -c '" + uplink.format(k=f"{T}/up_aether", p=key["up_edge"], a="10.87.0.2", e="192.0.2.2", m="10.87.0.1") + "'"))
    open(LOG, "w").close()
    start(*inside(0, f"python3 {os.path.abspath(__file__)} aether {LOG} {key['router']}").split())

    with open(os.open(CONF, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
        f.write(f'aether_url = "http://10.87.0.1:8081"\norganization = "main"\nradius_token = "a"\nedge_state_token = "b"\nedge_report_token = "c"\nstate_dir = "{T}"\npoll_secs = 1\n')
    run = [EDGE, CONF, "--key", f"{T}/edge"]
    edge = start(*run)
    check(wait(lambda: key["router"] in sh("wg show wg-netops peers || true")), "the edge makes its tunnel and adds the router Aether named")
    check(calls() and all(c.startswith("10.87.0.2 ") for c in calls()), "every call to Aether goes through the private tunnel")

    sh(inside(1, f"sh -c 'ip link add dev wg-r type wireguard && wg set wg-r private-key {T}/router peer {key['edge']} allowed-ips 10.88.0.1/32 endpoint 198.51.100.1:51820 persistent-keepalive 25 && ip addr add 10.88.0.2/16 dev wg-r && ip link set wg-r up'"))
    start("python3", "-m", "http.server", "9999", "--bind", "0.0.0.0", "--directory", T, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wait(lambda: reach("127.0.0.1", 9999))
    router = json.loads(sh(inside(1, f"python3 {os.path.abspath(__file__)} router")))
    check(router["login"], "a guest signs in: router, edge, Aether on the other server, and back")
    check(router["plain_port"] and not router["tunnel_port"], "from its tunnel a router reaches nothing else on the server")

    edge.kill(); edge.wait()
    check(key["router"] in sh("wg show wg-netops peers"), "routers stay connected while the edge is stopped")
    edge = start(*run)
    before = len(calls())
    check(wait(lambda: len(calls()) > before), "it starts again over the tunnel that is there")

    sh("ip link del wg-aether")
    time.sleep(1.5)
    before = len(calls())
    time.sleep(5)
    check(len(calls()) == before, "with the private tunnel down, nothing is sent to Aether in plain text")
    sh("nft flush chain inet netops output")  # proves the check above can fail
    check(wait(lambda: any(c.startswith("192.0.2.2 ") for c in calls(before)), 15), "(without the firewall rule it would have been)")

    edge.kill(); edge.wait()
    sh(" ".join(run) + " --down")
    check("wg-netops" not in sh("ip link") and "netops" not in sh("nft list tables"), "--down takes the tunnel and the rules away")
except BaseException as e:
    import traceback
    traceback.print_exc()
    print(getattr(e, "stderr", "") or "")
    results.append(False)
finally:
    for p in procs: p.kill()
    print(f"\n{sum(results)} of {len(results)} checks passed")
    sys.exit(0 if results and all(results) else 1)
