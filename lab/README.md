# Lab: the whole NetOps path with a pretend router

`run.sh` plays a MikroTik without any hardware. In a private network namespace (no root needed) it starts Aether and
`aether-edge`, makes a router, a profile and vouchers through NetOps' own functions, then `fake_router.py` behaves like
RouterOS: RADIUS login and accounting from the router's tunnel address, and an answer to a remote disconnect.

    HALCYON_PROJECT=/path/to/project HALCYON_ADMIN_PASSWORD=... ./lab/run.sh

It stops the project's Aether first (an embedded database allows one server) and starts it again afterwards. The project
needs `netops` and `microtik` installed and an admin with `netops.admin`. 18 checks, about a minute.

What it proves: the setup script is made, the router enrols its key once, the edge adds it as a WireGuard peer, a good code gets
time, rate and data limits, a wrong code is refused, accounting is counted, a second device is refused at `devices = 1`, NetOps
can cut a guest off, and an unknown sender gets silence.

What it cannot prove: that RouterOS itself accepts the script, or reads the reply attributes (the MikroTik vendor attribute
numbers are written from memory), or that a handshake with a real WireGuard peer comes up.
