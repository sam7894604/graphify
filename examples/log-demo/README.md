# Log-analysis demo (EdgeIPS Pro–style)

A tiny synthetic corpus showing graphify's new log capabilities. Five files,
three independent log formats, one real incident.

| File | Format | path_semantics |
|------|--------|----------------|
| `var/log/messages.log` | syslog (BSD) | historical_log |
| `app.log` | JSON-per-line | historical_log |
| `status.log` | EdgeIPS telemetry (JSON array) | historical_log |
| `proc/meminfo` | extensionless `/proc` dump | system_state |
| `etc/edgeips.conf` | config | configuration |

## Reproduce

```bash
python - <<'PY'
from pathlib import Path
from graphify.detect import detect
from graphify.extract import extract
from graphify.build import build_from_json
root = Path("examples/log-demo").resolve()
code = [Path(p) for p in detect(root)["files"]["code"]]
res = extract(code, cache_root=root)
G = build_from_json({"nodes": res["nodes"], "edges": res["edges"]}, root=root)
print(G.number_of_nodes(), "nodes", G.number_of_edges(), "edges")
PY
```

## What the graph reveals

Temporal correlation (±5 s) stitches one causal chain across three logs that
no single-file parser would connect:

```
12:03:14  PSU Module 2 vin sag      (messages.log)  ~  sensor VIN_2 alarm     (status.log)
12:03:15  nvme0 I/O timeout         (messages.log)  ~  nvme node_errors=12    (status.log)  ~  storage error (app.log)
12:03:16  Out of memory: dp_engine  (messages.log)  ~  mem used_pct=98.4      (status.log)
12:03:16  dataplane heartbeat lost  (messages.log)
12:03:48  device reboot (watchdog)  (messages.log)  ~  device throughput=0    (status.log)
```

`graphify-out/graph.json` is the committed artifact (42 nodes, 80 edges,
43 temporal_correlation edges, 8 communities).
