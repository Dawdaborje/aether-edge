# RouterOS-VM lab — real captive-portal guest flow end to end

Boots a **real MikroTik RouterOS CHR** under QEMU/KVM, joins it to a running **aether-edge** over
WireGuard, provisions it with the **NetOps setup script**, and drives a **virtual client** through the
captive portal with a voucher — all rootless, in one network namespace, no physical hardware.

It proves the parts the unit/`lab/` tests can't: that RouterOS actually **accepts the generated script**,
the **WireGuard handshake** comes up, the **hotspot redirect** works, and a voucher **authenticates over
RADIUS** with the **reply attributes** (time + data caps) applied.

## Prerequisites (all already present on this machine)

- QEMU/KVM (`/dev/kvm`), `ip`, `bridge`, `wg` (wireguard-tools), `nft`, `setpriv`, `ssh`, `curl`, `xorriso`, Python 3 with `pexpect`.
- The release binaries built: `aether/target/release/aether` and `aether-edge/target/release/aether-edge`.
- The CHR image at `image/chr-7.25.3.img` (download below — gitignored, never committed).
- An **isolated** Aether instance at `projects/vmtest` (a copy of `projects/networking`) — does **not** touch
  `projects/networking` or port 7890.

## One-time setup

```bash
# 1. CHR image (≈45 MB zip -> 128 MiB raw). Keep it in image/ (gitignored).
mkdir -p image && cd image
curl -LO https://download.mikrotik.com/routeros/7.25.3/chr-7.25.3.img.zip && unzip -o chr-7.25.3.img.zip && cd ..

# 2. Isolated Aether instance (copy; never use the live networking DB)
cp --reflink=auto -r ../../projects/networking ../../projects/vmtest

# 3. Provision NetOps settings + hook secrets + edge key (writes edge.toml, edge.key, lab-facts.json).
#    Start vmtest Aether on :7893 first, then run provision.py against it, then stop it.
../../aether/target/release/aether -c ../../projects/vmtest/aether.toml --http-port 7893 --serve 127.0.0.1:7893 -l info &
HALCYON_ADMIN_PASSWORD=<admin-pw> python3 provision.py     # uses the scratch copy in this repo
pkill -f vmtest/aether.toml
```

## Run the lab (repeatable)

```bash
HALCYON_ADMIN_PASSWORD=<admin-pw> unshare -Urn python3 lab_vm.py
```

Each run is self-contained: it mints a **fresh router + one-time enrol code + vouchers**, boots a **fresh
CHR overlay**, and tears everything down at the end. Logs and evidence land in `run-logs/`
(`lab.log`, `router-console.log`, `aether.log`, `edge.log`, `evidence.txt`). Expect **17/17 PASS**.

## Topology (all inside one `unshare -Urn` net namespace)

```
  brwan 198.51.100.1/24  ──tapwan──►  CHR ether1  (WAN 198.51.100.2)
  aether-edge: wg-netops 10.88.0.1/16, WireGuard :51820 on brwan ; RADIUS 1812/1813 on the tunnel
  vmtest Aether: 0.0.0.0:7893  (edge talks to it on loopback; also serves enrol)
  brlan (pure L2)  ──taplan──►  CHR ether2  (hotspot gateway 10.5.50.1/24)
                   ──vbr/veth──►  client netns  (10.5.50.50, the "phone")
```

- Router interaction is over **SSH** (serial console only sets password/SSH/WAN IP — a raw serial line wraps
  and mangles long commands). The 22 KB setup script is served over HTTP and `/tool fetch` + `/import`ed.
- The CHR auto-enrol uses HTTPS with `check-certificate=yes`; the lab lets that fail gracefully and **enrols
  the router's key manually** over loopback (exactly what a real operator does if the fetch can't verify TLS).

## What each stage proves

| Stage | Check |
|---|---|
| 1–2 | netns + bridges + taps + client; vmtest Aether up; fresh router/script/vouchers minted |
| 3 | **RouterOS accepts the NetOps setup script**; RADIUS client points at the edge; hotspot server created |
| 4 | Aether accepts the router's WireGuard public key (enrol) |
| 5–6 | edge adds the router as a `/32` peer; **WireGuard handshake up**; tunnel carries traffic |
| 4 | **auto-enrol over HTTPS** (`/tool fetch … check-certificate=yes` against a trusted cert) registers the key — no manual paste |
| 7 | **hotspot intercepts** the unauthenticated client (302 → `/login`); the login page points to the HTTPS portal; **guest reaches the branded HTTPS portal pre-auth** (walled-garden SNI + valid TLS) |
| 8 | **voucher authenticates over RADIUS**; active session carries the **reply attributes** (24 h time-left, 500 MB cap); session reported to NetOps |

## HTTPS portal + auto-enrol (both proven, with the two things production needs)

The lab uses a hostname (`portal.lab.test` via a RouterOS static DNS entry) and a TLS front (`socat` on :443 → Aether)
with a cert whose SAN is that hostname and `CA:TRUE`, imported into RouterOS as trusted. With that in place **both**
work with no manual steps:
- **Auto-enrol** over HTTPS (`check-certificate=yes`) registers the router's key automatically.
- **Guests reach the branded HTTPS portal before authenticating** (the walled-garden host entry the setup script adds
  matches the TLS SNI, and the cert verifies).

So in production both need exactly two things: (1) the portal host is a **real hostname the router can resolve**
(public DNS or a static entry), and (2) it serves a **TLS cert the router trusts** (a public CA, or a CA imported into
RouterOS) **whose SAN matches that hostname**. Miss either and the router falls back to its own plain login page and
you paste the key into NetOps by hand — guests still get online, just without the branded screen.

## Known limits (by design, not failures)

- **No upstream internet** in the netns, so the client's post-auth fetch to a public IP returns `000`. The
  authentication itself is proven by the router's active-session table and NetOps.
- **ICMP to 10.88.0.1 is firewalled off** by the edge ("routers reach RADIUS and nothing else"); the tunnel's
  RADIUS path is proven by the voucher actually authenticating, not by ping.
- The HTTPS portal + auto-enrol **are** exercised here (see the section above) — they need a resolvable hostname and a
  trusted cert, which the lab supplies with a static DNS entry + an imported self-signed CA.
