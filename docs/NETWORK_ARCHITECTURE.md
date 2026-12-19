# Network architecture and deployment modes
| Mode | What AEROLITH can do | What it cannot do |
|---|---|---|
| **DNS-only** (clients/router use AEROLITH as DNS) | filtering, cache, DNS stats per client IP, resolver intelligence | shape or prioritise traffic, measure per-device bandwidth |
| **Gateway** (AEROLITH routes LAN↔WAN) | everything incl. tc/CAKE shaping, per-device accounting | — (requires two interfaces or VLANs) |
| **Transparent bridge** | shaping + accounting without readdressing | requires two NICs, careful failover |
| **Router integration** | depends on router API (planned) | — |

AEROLITH never changes gateway, DHCP or DNS settings silently. Each mode has a guided procedure with a
validation step and a documented rollback (see INSTALL_LINUX.md).
