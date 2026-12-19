# Security model
- **Privilege:** `aerolithd` runs as user `aerolith`; binding :53 uses `CAP_NET_BIND_SERVICE`;
  traffic control uses a narrow helper with `CAP_NET_ADMIN` (phase 6). Windows service: LocalService
  where possible.
- **API:** loopback by default. Remote requires TLS and token auth (argon2-hashed credentials, phase 4).
  No endpoint executes arbitrary commands.
- **Local IPC (Windows):** named pipe with an ACL restricted to SYSTEM, Administrators and the
  interactive user.
- **Inputs:** config is strictly typed (unknown keys rejected); blocklists parsed line by line with size
  and line limits; DNS packets parsed with bounded sizes.
- **Updates:** GitHub Releases only; SHA-256 checksum required; signature verification when signing
  keys exist; user approval before install; config backup and rollback.
- **Privacy:** no telemetry; query log off-by-default on desktop, retention-limited on server.
- **Audit:** every configuration or system change is written to the change journal.
