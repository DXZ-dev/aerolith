# Routers and switches

AEROLITH can read the status of your network equipment. It is **read-only**: it only asks for status and never changes the device.
Each device needs a read-only account; the exact lines are shown in the interface (Network → Routers & switches).

| Type | How it connects | What it reads | Tested |
|---|---|---|---|
| MikroTik RouterOS 7 | REST API over HTTPS (`www-ssl`) | model, version, uptime, CPU, memory, interface rates, DHCP leases (host names), ARP count | simulated device only |
| OpenWrt | `ubus` JSON-RPC over HTTPS (`uhttpd-mod-ubus`, `rpcd`) with a read-only ACL | board, uptime, load, memory, interface rates, DHCP leases / host hints | simulated device only |
| Any switch or router with SNMP | SNMP v2c, GET-NEXT only, UDP 161 | system name and description, uptime, interface state and 64-bit counters, ARP table size | simulated agent over real UDP |

Rules that apply to all of them:
- Only private IP addresses are accepted (`https://192.168.x.x`, `snmp://10.x.x.x`). Names are not accepted.
- Credentials are stored in the server's settings file (permissions 0600), are never shown again and are removed from error messages.
- Self-signed certificates are accepted on that private link, which is why the account must be read-only.
- Interface rates come from two consecutive readings (the first reading has no rate); a counter that goes down (restart) gives no rate for that reading.
- Host names from a router's DHCP server are offered as device names in Devices (source "your router"). A name you give yourself always wins.

"Simulated device" means the integration was tested against a stand-in that answers in the documented format, not against real hardware.
If your device answers differently, the error shown in the interface says what it answered.
