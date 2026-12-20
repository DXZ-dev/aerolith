# Gateway mode (step 2 prepared — nothing is applied unless you press Apply)

DNS-only AEROLITH cannot shape traffic: it never sees the packets of games, streams or downloads.
Gateway mode puts the server in the traffic path so it can. **Nothing in this document is active.**
The web interface (Bandwidth screen) shows a read-only readiness check of the machine.

## What it needs
- Devices send their internet traffic through the server: it is their gateway (router on a stick or two NICs) or a transparent bridge.
- Tools: `tc` (iproute2), `nftables`; kernel qdiscs CAKE (preferred), FQ-CoDel, HTB.
- `net.ipv4.ip_forward=1` and NAT/forwarding rules in a dedicated nftables table owned by AEROLITH.
- `CAP_NET_ADMIN` for the service (the unit currently grants only `CAP_NET_BIND_SERVICE`), or a small privileged helper that applies a fixed, validated set of commands (no arbitrary command execution through the API).

## Plan (each step journaled and reversible)
1. Measure the real link speed (download/upload) and its bufferbloat under load.
2. Install CAKE on the WAN interface, bandwidth set just below the measured speed (removes lag while downloading).
3. Classify flows per device and activity (existing DNS-based detection, then conntrack/ports) and map them to CAKE tins / nftables marks.
4. Dynamic policy: raise priority for games and calls while active, slow background downloads only when something sensitive runs; minimum durations and hysteresis so policies do not flap.
5. Rollback: one command removes the AEROLITH qdisc and nftables table; also run automatically if the health score drops after a change.

## Authorization
Enabling it changes how the owner's network works. It requires the owner's explicit approval, a guided setup that shows each change before applying it, and the router/gateway is never modified silently.

## What exists now (0.1.5)
Bandwidth → "Guided setup" shows three steps, each with its exact commands, why, and how to undo:
1. **Permission** (you run it, AEROLITH never grants it to itself): `CAP_NET_ADMIN` for the service.
2. **Smart queue (CAKE)** on one interface, speed just below the measured upload. Applied only with the Apply button, recorded in the journal,
   checked right after (undone automatically if the internet stops working), undone with the Undo button; the previous queue is stored and restored.
   Tested on a dummy interface (apply, validation, undo, journal). Lasts until the server restarts.
3. **Pilot**: ONE device (chosen by you, private LAN address only, not the router or this server) may use this server as its gateway for 30 min / 1 h / 3 h.
   AEROLITH turns on forwarding and installs its own nftables table (`ip aerolith`: forward + masquerade for that device only, policy accept, nothing dropped),
   shows the exact rules first, counts the pilot's packets, ends by itself at the deadline (also after a restart), and `End pilot` removes the table and restores `ip_forward`.
   You set the gateway and DNS on that one device by hand (steps shown); your router and the other devices are never touched.
   Tested on the VM: apply, validation (router, public address, duration), counters, second pilot refused, undo (nftables ruleset identical afterwards), expiry.
   Not tested: real traffic from a device (needs your pilot device).
Not done yet: per-device priority and limits, game ping/jitter, adaptive profiles that change traffic, whole-network gateway, route failover. They build on the pilot.
API: `GET /gateway/plan`, `POST /gateway/apply`, `POST /gateway/undo` (see API.md).
