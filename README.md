# aether-edge

Lightweight server program for Aether plugins: it does on a server what a plugin cannot. Today that is NetOps' routers. It decides nothing;
Aether does. Moved here from `enterprise_plugins/netops-edge` on 2026-12-20; the names `x-netops-edge` and `wg-netops` are part of the
agreement with NetOps and stay.

| Job | How |
|---|---|
| RADIUS | Listens on UDP 1812 and 1813 on the tunnel address only. Each router is a client with its own secret. Calls the `radius` hook. |
| Tunnel | Makes `wg-netops` and its firewall: routers reach RADIUS and nothing else. |
| Peers | Every few seconds asks `edge_state` and makes the WireGuard peers match (`/32` each). |
| Disconnect | Sends a RADIUS Disconnect-Request (UDP 3799) to a router for each session Aether lists. |
| Figures | Reads each router once a minute (API, port 8728, as `halcyon-read`) — over the tunnel, or at its direct LAN address when NetOps gives one and the tunnel is down (private addresses only). Reports load, temperature, ports and PoE, model/serial/firmware, and per-Wi-Fi-device link rate and data, and has the router ping or ask the devices behind it. Boxes that asked for an address and are not signed-in guests are reported too. |
| Changes | Makes a change asked for in NetOps as `halcyon-change`, with an undo on the router first; hands the router's own update job its code, and lets a guest who pays pass (`setup`, `pay`, `signin`). See `netops/docs/edge.md`. |
| State | Reports each router as online through `edge_report` when its tunnel had a handshake in the last 3 minutes, or when it answers at its direct LAN address. |

Safety rules: it changes nothing if Aether's answer is missing or invalid (one bad entry rejects all of it); a login Aether
cannot answer is rejected; accounting Aether cannot take is kept in `state_dir/acct-queue.jsonl` and replayed in order;
`aether_url` must be on this machine or in the private tunnel; the config file must not be readable by others; it needs only `CAP_NET_ADMIN`, and `CAP_NET_RAW` to hear the pings by which it finds the provider of each internet line (without it those lines have no name).

## Try it on one computer

```sh
cargo run -- clients -w --key wg.key
```

`clients` is a folder with one settings file per client (mode 600, or 640 with the edge's own group; see `deploy/aether-edge.toml`); one file works too. `-w` asks for your sudo password
when it needs it and makes `wg.key` if there is none. Git ignores `clients/` and `*.key`: they hold secrets.

It makes the tunnel `wg-netops` and the firewall around it, gives up root (it goes on as you, with the right to change networks only), and prints
the public key routers need. Ctrl-C stops it; the tunnel stays, so a restart cuts nobody off. `--down` takes tunnel and rules away.
It needs `wg` (wireguard-tools), `ip`, `nft` and `setpriv`.

## Install

```sh
cargo build --release                       # target/release/aether-edge
sudo install -m 755 target/release/aether-edge /usr/local/bin/
sudo useradd --system --no-create-home aether-edge
sudo install -m 600 -o aether-edge deploy/aether-edge.toml /etc/aether-edge.toml   # then fill it in
sudo install -m 600 -o aether-edge /dev/null /etc/aether-edge.key && wg genkey | sudo tee /etc/aether-edge.key >/dev/null
sudo install -m 644 deploy/aether-edge.service /etc/systemd/system/ && sudo systemctl enable --now aether-edge
```

On Ubuntu, AppArmor lets `wg` read keys in `/etc/wireguard` only: keep the key there (folder `root:aether-edge`, mode 710) and add
`--key /etc/wireguard/aether-edge.key` to `ExecStart`.

## On a server of its own

The edge and Aether can be on two servers, joined by a second WireGuard tunnel, `wg-aether`:

1. Both: make a key (`wg genkey`), fill in `/etc/wireguard/wg-aether.conf` from `deploy/wg-aether.conf` (edge) and `deploy/wg-aether-server.conf`
   (Aether), then `sudo systemctl enable --now wg-quick@wg-aether`.
2. Aether's server: the last block of `deploy/Caddyfile` opens the three inner hooks to that tunnel only. Aether itself stays on `127.0.0.1`.
3. Edge: `aether_url = "http://10.87.0.1:8081"`.

The addresses `10.87.0.x` and the name `wg-aether` are fixed. The edge's firewall drops anything for them that would leave outside the tunnel, so
secrets never cross the internet in plain text. Keep both servers near each other: a login must be answered within 2.5 seconds.

**Aether's request limit.** Calls with a right secret are not limited. Wrong secrets are: after 300 refused calls in a minute, Aether stops answering this
server for that client for the rest of the minute. An Aether older than 0.6.0 counts every call, which cuts off a busy edge.

Make the three hook secrets in NetOps (`/api/ui/inbound/netops/<name>/secret` as an organization administrator): `radius`,
`edge_state`, `edge_report`; and `enrol` for the routers (its secret goes in NetOps settings).

## Many clients on one server

Give a folder in place of the file: `ExecStart=/usr/local/bin/aether-edge /etc/aether-edge.d`, one `<client>.toml` each, with
`blocks = ["10.88.1.0/24"]`. State is kept per client. `deploy/add-client.py` makes the organization `org_<client>`, its hook
secrets, a free block and the file; `--help` explains it. `deploy/Caddyfile` gives every client its subdomain and keeps the three
inner hooks off the internet. Aether Platform does the same by itself for clients whose plan has NetOps; its user then writes the
folder (`chown platform:aether-edge`, `chmod 2750`). Use one or the other for a folder. Files are read again every few seconds, so adding or removing a client needs no restart.

## Test

`unshare -Urn python3 lab/two_servers.py` runs the edge, a stand-in for Aether and a router in three separate networks, with real WireGuard
and firewall rules: no root, about 15 seconds. `lab/run.sh` uses a real Aether.

`cargo test` covers the RADIUS packets, the answers to logins and accounting, the peer plan and validation, and the HTTP
calls to Aether (against a fake), the RouterOS API and changes with undo (against canned answers). Two clients were also tested with real
WireGuard and Aether Enterprise in a network namespace. Setup, logins, disconnecting a guest and letting a
device pass by its MAC address were tested on a RouterOS 7.25.3 virtual router. **Not tested on a real router: figures per access point and changing settings.**
