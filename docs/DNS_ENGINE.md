# DNS Engine
Pipeline per query: **parse → validate → filter → cache → upstream (with failover) → cache store → reply.**

- Listeners: UDP and TCP on the configured address (default `127.0.0.1:15353` in dev; `0.0.0.0:53`
  on a server only after the admin enables it). Malformed packets are dropped / answered FORMERR.
- Filtering: blocked names receive `0.0.0.0` / `::` (mode `null_ip`, default) or NXDOMAIN (mode
  `nxdomain`). The decision records rule text + source for explanation.
- Cache: key = (lowercased name, type, class). TTL = min TTL in answer (negative answers: SOA minimum,
  RFC 2308), capped by `max_ttl`, never extended. Remaining TTL is rewritten on each hit.
- Upstreams: ordered list; each query goes to the current preferred upstream; on timeout/SERVFAIL the
  next healthy upstream is tried. Health uses consecutive-failure counts and a recovery probe.
- Protocols: UDP and TCP implemented first; DoH/DoT/DoQ planned (phase 2 continuation).
- DNSSEC: the DO bit is forwarded; validation is delegated to a validating upstream or optional Unbound.
