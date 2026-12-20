# Monitoring with Prometheus and Grafana

AEROLITH publishes Prometheus metrics at `/api/v1/metrics` (use a **read** API token: **Settings → Account and
security → API tokens**).

```yaml
# prometheus.yml
scrape_configs:
  - job_name: aerolith
    metrics_path: /api/v1/metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/aerolith.token
    static_configs:
      - targets: ["192.168.1.2:8053"]
```

Import [`grafana/aerolith-dashboard.json`](grafana/aerolith-dashboard.json) in Grafana (**Dashboards → New →
Import**) and choose your Prometheus data source. Nine panels: queries per second, blocked share, cache share,
resolver latency and health, resolver failures, blocklist size, the per-device limit, uptime.

> **Checked:** the metric names and labels in the dashboard are the ones the server prints (verified against the code
> and a live `/metrics` output). The dashboard has **not** been opened in a real Grafana yet; if a panel looks wrong,
> edit its query, the metrics are simple counters and gauges.
