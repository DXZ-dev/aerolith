# Roadmap
Phases follow docs/MASTER_SPEC.md §17, **re-prioritised by the owner on 2026-12-19: AEROLITH Server
(Debian/Ubuntu) with its web interface ships first; the Windows desktop app comes after.**
A phase is done only when its Definition of Done is met.

- [x] **0 Foundation** — repo, docs, conventions, CI workflow (CI not yet run on GitHub)
- [x] **1 Shared core** — config, logging, SQLite + migrations, change journal, API foundation
- [ ] **2 DNS engine** — ✅ UDP/TCP server, forwarding, failover, TC→TCP retry · ⏳ benchmarking, weighted selection, DoH/DoT
- [ ] **3 Cache & filtering** — ✅ TTL cache + thresholds, list parsing, allow/deny, explanations · ⏳ remote list manager, versions/rollback, schedules
- [ ] **4 Linux server** — systemd, install/update/uninstall, **web admin UI**, auth + TLS, device discovery
- [ ] **5 Windows desktop** — service, GUI, local DNS integration, installer (WiX), Update Center
- [ ] **6 Adaptive network** — flow classification, profiles, policy engine, tc/CAKE shaping
- [ ] **7 Gaming / streaming / download** — detection, monitoring, reports
- [ ] **8 Advanced networking** — diagnostics, health score, routing, multi-WAN, failover
- [ ] **9 Production** — audits, performance, installer/update validation, signed releases
