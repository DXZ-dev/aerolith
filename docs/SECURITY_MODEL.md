# Security model
- **Privilege:** `aerolithd` runs as user `aerolith`; binding :53 uses `CAP_NET_BIND_SERVICE`;
  traffic control uses a narrow helper with `CAP_NET_ADMIN` (phase 6). Windows service: LocalService
  where possible.
- **API / web UI:** loopback by default; any other address requires `api.tls` (self-signed or custom
  certificate, key file mode 0600) and login, and by default only private-network clients are accepted;
  plain HTTP on the TLS port only receives a redirect. Login required by
  default: one administrator password stored as an argon2id hash (set with `aerolithd set-admin-password`,
  min. 10 chars); 256-bit random session tokens in memory, sent as an HttpOnly SameSite=Strict cookie or
  `Authorization: Bearer`; sessions issued before a password change are rejected; 5 failed logins per IP
  lock that IP out for 5 minutes; state-changing requests with a foreign `Origin` are rejected. CSP
  `default-src 'self'`, no external resources. No endpoint executes commands.
- **Local IPC (Windows):** named pipe with an ACL restricted to SYSTEM, Administrators and the
  interactive user.
- **Inputs:** config is strictly typed (unknown keys rejected); blocklists parsed line by line with size
  and line limits; DNS packets parsed with bounded sizes.
- **Updates:** GitHub Releases only; SHA-256 checksum required; signature verification when signing
  keys exist; user approval before install; config backup and rollback.
- **Privacy:** no telemetry; query log off-by-default on desktop, retention-limited on server.
- **Audit:** every configuration or system change is written to the change journal.
