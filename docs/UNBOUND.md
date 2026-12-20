# Using Unbound with AEROLITH
AEROLITH forwards to resolvers; it does not recurse on its own. To resolve from the root servers (no third-party
resolver sees your lookups), run Unbound locally and add it as a resolver:

1. `sudo apt install unbound`, set `interface: 127.0.0.1`, `port: 5335` in `/etc/unbound/unbound.conf.d/local.conf`, restart it.
2. In `aerolith.toml` add `[[dns.upstreams]] name = "Unbound" address = "127.0.0.1:5335" protocol = "udp"`.

Status: AEROLITH's own tests use loopback stand-in resolvers; this combination has **not** been tested against a real Unbound
by the maintainers. First lookups are slower (recursion); the cache hides that for repeated names.
