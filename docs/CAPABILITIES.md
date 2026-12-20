# What AEROLITH does

AEROLITH is a self-contained network server: it answers DNS for every device, blocks ads, trackers and
unwanted sites, makes the connection faster and more reliable, and explains what is happening on the
network. It adapts to the network it is installed on: addresses, interfaces, router, resolvers and
cache size are detected, and every number it shows is measured.

## Protection
- Blocklists by category (ads, trackers, malware, phishing, scams, adult, gambling, social, cryptomining,
  telemetry, bypass attempts), updated daily, validated before use, previous version kept.
- Your own rules: domains, wildcards, regular expressions, exceptions, temporary exceptions; every block
  names the rule and the list that caused it.
- Per-device limits by service category, with schedules and timers.
- Safe search for the large search engines and video sites.
- Local DNS: your own names, wildcard names, forwarding a domain to another server.
- DNS over HTTPS and DNS over TLS served to your own devices.
- Per-device query limit against misbehaving devices; account password, two-step login and API tokens.

## Speed and reliability
- Automatic choice of the best resolvers from measurements taken on this network, re-checked every
  few seconds or minutes, with encrypted DNS and DNSSEC-validating resolvers preferred.
- Cache with prefetch, serve-stale, cleanup thresholds and profiles; warm encrypted connections.
- Automatic failover and recovery; bufferbloat test; connection-type check (NAT, carrier NAT, IPv6).
- Optional smart queue (CAKE) on the server's interface, with preview, health check and undo.

## Knowing the network
- Devices by name (you, DHCP, the device itself, the router), vendor and type, IPv4 and IPv6 together.
- Query log: who asked for what and what happened (memory, disk with retention, or off).
- Network doctor: findings in plain language with evidence, weekly report, unusual-behaviour and
  new-device alerts, devices that bypass the server.
- Alerts by Telegram, ntfy, webhook or Home Assistant; Prometheus metrics; database backup and restore.

## Not done yet
See `DEVELOPMENT_STATUS.md` for the honest list (for example DoQ, a recursive resolver, traffic priority
per device without a gateway deployment, and per-game latency).
