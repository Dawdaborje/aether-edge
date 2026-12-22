#!/usr/bin/env python3
"""Adds one client to a NetOps server: organization, apps, tunnel addresses, hook secrets and the edge's settings file.

  sudo -u aether-edge ./add-client.py acme "Acme Wi-Fi" --domain example.com --email owner@acme.com \
      --server-key <public key of wg-netops> --endpoint wg.example.com

It asks for your super user and the client's first password; neither is stored. Safe to run again after a failure: what is
done is kept, and only missing parts are made. Run it next to Aether. With the edge on another server, add
--edge-aether http://10.87.0.1:8081 and copy the finished file there (scp); keep this folder, it says which addresses are taken.
"""
import argparse, getpass, glob, http.client, json, os, re, sys, tomllib
from urllib.parse import quote, urlsplit

APPS = ["microtik", "grandstream", "netops", "halcyon", "network_dashboards"]
HOOKS = {"radius": "radius_token", "edge_state": "edge_state_token", "edge_report": "edge_report_token"}


class Server:
    """Aether's web API as a browser would use it, with the client chosen by host name."""

    def __init__(self, url, host):
        at = urlsplit(url)
        if at.scheme != "http" or at.hostname not in ("127.0.0.1", "localhost"):
            sys.exit("--aether must be on this machine (http://127.0.0.1:...): secrets pass through it")
        self.at, self.host, self.jar = at, host, {}

    def ask(self, method, path, body=None, good=(200, 201)):
        c = http.client.HTTPConnection(self.at.hostname, self.at.port or 80, timeout=300)
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        data = b"" if body is None else json.dumps(body).encode()
        for k, v in {"Host": self.host, "Origin": f"https://{self.host}", "Content-Type": "application/json", "Content-Length": str(len(data)),
                     "Cookie": "; ".join(f"{k}={v}" for k, v in self.jar.items()), "X-CSRF-Token": self.jar.get("aether_csrf", "")}.items():
            c.putheader(k, v)
        c.endheaders(data)
        r = c.getresponse()
        text = r.read().decode()
        for line in r.headers.get_all("Set-Cookie") or []:
            name, value = line.split(";")[0].split("=", 1)
            self.jar[name] = value
        try:
            answer = json.loads(text) if text else {}
        except ValueError:
            answer = {"error": text[:200]}
        if good and r.status not in good:
            raise SystemExit(f"{method} {path}: {r.status} {answer.get('error', answer)}")
        return r.status, answer

    def sign_in(self, user, password):
        self.ask("GET", "/api/auth/methods")
        _, a = self.ask("POST", "/api/auth/login", {"username": user, "password": password})
        if a.get("mfa"):
            self.ask("POST", "/api/auth/mfa/challenge/verify", {"code": input("Code from your authenticator app: ").strip()})


def free_block(folder, skip):
    """The first 10.88.N.0/24 no other client's file has."""
    used = set()
    for path in glob.glob(os.path.join(folder, "*.toml")):
        if path == skip:
            continue
        with open(path, "rb") as f:
            blocks = tomllib.load(f).get("blocks", [])
        if not blocks:
            sys.exit(f"{path} has no blocks, so it claims every tunnel address. Give it its own first.")
        for b in blocks:
            m = re.fullmatch(r"10\.88\.(\d+)\.0/24", b)
            if not m:
                sys.exit(f"{path}: {b} is not a 10.88.N.0/24 block; choose the new client's with --block")
            used.add(int(m[1]))
    return next((f"10.88.{n}.0/24" for n in range(1, 255) if n not in used), None) or sys.exit("no address block is left")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("client", help="its name in addresses: acme gives acme.<domain>")
    p.add_argument("name", help='its name for people: "Acme Wi-Fi"')
    p.add_argument("--domain", required=True)
    p.add_argument("--email", required=True, help="the client's contact address, and the e-mail of its first account")
    p.add_argument("--server-key", required=True, help="public key of wg-netops on this server")
    p.add_argument("--endpoint", required=True, help="host name routers send WireGuard traffic to")
    p.add_argument("--port", default="51820")
    p.add_argument("--block", help="its tunnel addresses; the first free 10.88.N.0/24 when left out")
    p.add_argument("--clients", default="/etc/aether-edge.d", help="folder with one settings file per client")
    p.add_argument("--aether", default="http://127.0.0.1:8080")
    p.add_argument("--edge-aether", help="only when the edge is on another server: where it finds Aether, such as http://10.87.0.1:8081")
    p.add_argument("--user", default="admin", help="your super user")
    a = p.parse_args()
    if not re.fullmatch(r"[a-z][a-z0-9]{1,30}", a.client):
        sys.exit("the client's name is 2 to 31 small letters and digits, starting with a letter")
    if not re.fullmatch(r"[A-Za-z0-9+/]{43}=", a.server_key):
        sys.exit("--server-key is not a WireGuard public key")
    if a.edge_aether and not re.fullmatch(r"http://10\.87\.0\.\d{1,3}:\d{1,5}", a.edge_aether):
        sys.exit("--edge-aether is an address in the private tunnel, such as http://10.87.0.1:8081")
    if not os.access(a.clients, os.W_OK | os.X_OK):
        sys.exit(f"cannot write in {a.clients}")
    path = os.path.join(a.clients, a.client + ".toml")
    if os.path.exists(path):
        sys.exit(f"{path} exists: this client is already set up. New hook secrets would cut its routers off.")
    block, host = a.block or free_block(a.clients, path), f"{a.client}.{a.domain}"

    root = Server(a.aether, a.domain)
    root.sign_in(a.user, getpass.getpass(f"Password of {a.user}: "))

    have = [o["db_name"] for o in root.ask("GET", "/api/ui/organizations")[1]["organizations"]]
    org = f"org_{a.client}"  # the database Aether looks for at <client>.<domain>
    account = f"{a.client}_admin"
    password = getpass.getpass(f"Password of the client's account {account} ({'it exists' if org in have else 'choose its first one'}): ")
    if org in have:
        print("organization is there already")
    else:
        _, made = root.ask("POST", "/api/ui/organizations", {"name": a.name, "email": a.email, "identifier": org,
                           "member": {"mode": "new", "username": account, "email": a.email, "password": password}})
        if made["organization"]["db_name"] != org:
            sys.exit(f"Aether named the organization {made['organization']['db_name']}, not {org}")
        print(f"organization made; its account is {account}")

    _, out = root.ask("POST", "/api/ui/catalog/install", {"plugins": APPS, "organizations": [org]})
    bad = [o["error"] for o in out.get("organizations", out.get("results", [])) if o.get("error")]
    if bad:
        sys.exit(f"apps: {bad[0]}")
    print("apps installed")

    its = Server(a.aether, host)  # only the client's own administrator may make hook secrets
    its.sign_in(account, password)
    secret = lambda hook: its.ask("POST", f"/api/ui/inbound/netops/{hook}/secret")[1]["secret"]
    values = {"server_public_key": a.server_key, "endpoint_host": a.endpoint, "endpoint_port": a.port, "portal_host": host,
              "enrol_url": f"https://{host}/api/hooks/{org}/netops/enrol", "enrol_token": secret("enrol"),
              "hotspot_name": f"{a.client}-wifi.{a.domain}", "tunnel_blocks": block}
    for key, value in [(f"netops.{k}", v) for k, v in values.items()] + [("halcyon.portal_url", f"https://{host}/web/portal"), ("halcyon.brand_name", a.name)]:
        its.ask("PUT", f"/api/settings/{quote(key)}", {"value": value})
    lines = {"aether_url": a.edge_aether or a.aether, "organization": org, **{field: secret(hook) for hook, field in HOOKS.items()}}
    text = "".join(f"{k} = {json.dumps(v)}\n" for k, v in lines.items()) + f"blocks = [{json.dumps(block)}]\n"
    # Written whole under another name first: the edge reads this folder every few seconds.
    with os.fdopen(os.open(path + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(text)
    os.rename(path + ".new", path)
    print(f"tunnel addresses {block}; " + (f"now copy {path} to the same folder on the edge server, owned by aether-edge, mode 600" if a.edge_aether else f"aether-edge picks up {path} by itself"))
    print(f"\nReady: https://{host}/web\nStill for a person to do there: the Modem Pay key (Settings, Bridges) and the first router.")


if __name__ == "__main__":
    main()
