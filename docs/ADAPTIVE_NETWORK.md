# Adaptive Network Intelligence (design; phase 6)
- Unit of classification: **flow/application**, not device. A device carries a set of concurrent
  activities, each `{kind, app?, confidence 0..1, evidence[]}`.
- Evidence sources: Windows process + socket table; server-side DNS names resolved by the device,
  flow tuples, packet-size/rate patterns. No single port/domain is sufficient on its own.
- Policy = f(device policy, activity, confidence, measured congestion, user prefs, link capacity).
  Below the confidence threshold the safe default (Balanced) applies.
- Stability: minimum policy hold time and hysteresis; every applied policy is journaled and reverted
  automatically if health metrics degrade.
- Enforcement (Linux, in traffic path only): CAKE with diffserv tins or HTB + fq_codel; nftables marks
  map flows to classes. Without traffic-path placement the engine only recommends.
