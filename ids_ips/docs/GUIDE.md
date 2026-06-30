# Lightweight Flow-Based IDS/IPS — Setup & Evaluation Guide

A lightweight, flow-based Intrusion Detection and Prevention System that detects
reconnaissance (port-scanning) attacks on LAN open ports through a three-stage
sequential pipeline, blocks offending sources with `iptables`, persists events
to SQLite, and surfaces everything on a real-time Flask dashboard.

This guide takes you from a clean Ubuntu Desktop 22.04.5 VirtualBox VM to a
working demonstration and a reproducible evaluation. Every command is written to
be typed directly into the guest terminal (no host-to-guest clipboard needed).

---

## 1. What you are building

The system implements the three-stage pipeline from the proposal:

| Stage | Name | What it does | Threshold (configurable) |
|-------|------|--------------|--------------------------|
| One   | TCP flag inspection | Classifies each packet as SYN / FIN / NULL / XMAS scan, or discards it | flag signatures |
| Two   | Destination port variation | Confirms a source is scanning by counting unique destination ports in a time window | `unique_port_threshold` |
| Three | Connection-rate thresholding | Classifies a confirmed source as Reconnaissance Activity when its connection rate is abnormal | `connection_rate_threshold` |

On a confirmed detection the system inserts an `iptables` REJECT rule plus a
per-source rate limit, writes an alert and block record to SQLite, and the
dashboard shows it live. An administrator can remove a block with one click.

### Project layout

```
ids_ips/
├── config/
│   └── config.yaml          # all thresholds live here (no code edits needed)
├── ids/
│   ├── capture.py           # Scapy packet capture (Stage One input)  — FR-01
│   ├── detector.py          # the three-stage pipeline                — FR-02..04
│   ├── prevention.py        # iptables blocking + rate limiting       — FR-05/06
│   ├── database.py          # SQLite schema + queries (4 tables)      — FR-08
│   ├── engine.py            # orchestrates capture→detect→prevent→log
│   └── main.py              # entry point
├── dashboard/
│   ├── app.py               # Flask backend + JSON API                — FR-09/10
│   └── templates/
│       └── dashboard.html   # the monitoring UI
├── tests/
│   ├── test_detector.py     # unit tests for the pipeline
│   └── simulate_attack.py   # generate synthetic scans (no Nmap needed)
└── requirements.txt
```

---

## 2. The evaluation testbed

The formal evaluation uses **two virtual machines** on a single **isolated
VirtualBox internal network**, so scan traffic never reaches systems outside the
lab (the ethical-containment commitment in the methodology). Static addressing in
`192.168.56.0/24` keeps runs reproducible. This matches the topology in Figure
4.6 of the proposal.

| Role | VMs | Operating system | IP address |
|------|-----|------------------|------------|
| Attacker | 1 | Kali Linux (Nmap) | 192.168.56.66 |
| Monitor — IDS/IPS + dashboard + target services | 1 | Ubuntu Desktop 22.04.5 LTS | 192.168.56.20 |
| **Total** | **2** | | |

The monitor node does double duty: it runs the detection engine and dashboard,
**and** it exposes the open services that the attacker scans, so detection can be
evaluated against a single, fully instrumented host. No separate target VM is
needed.

```
   ┌──────────────────────────────────────────────────────────┐
   │            VirtualBox "intnet" (isolated LAN)              │
   │              192.168.56.0/24 · no external access          │
   │                                                            │
   │  ┌────────────┐               ┌──────────────────────────┐ │
   │  │  VM 1      │   port scans  │  VM 2 · MONITOR NODE      │ │
   │  │  Attacker  │ ────────────▶ │  Ubuntu Desktop 22.04.5   │ │
   │  │  Kali+Nmap │               │  .56.20                   │ │
   │  │  .56.66    │ ◀ ─ ─ ─ ─ ─ ─ │  ┌────────────────────┐   │ │
   │  └────────────┘  captures /   │  │ IDS/IPS engine     │   │ │
   │                  inspects     │  │ Target services    │   │ │
   │                               │  │ Admin dashboard    │   │ │
   │                               │  └────────────────────┘   │ │
   │                               └──────────────────────────┘ │
   └──────────────────────────────────────────────────────────┘
```

For development and demos you can run the **whole system on the monitor node
alone** (the attacker too, via the built-in simulator — zero extra VMs) as shown
in Section 6. The two-VM testbed above is only needed for the live network
evaluation with Nmap (Section 7).

---

## 3. Prerequisites (monitor node — Ubuntu Desktop 22.04.5)

Open a terminal on the monitor VM and install the system packages:

```bash
sudo apt update
sudo apt install -y python3 python3-pip git iptables
```

Get the project onto the VM. If you are using Git:

```bash
git clone <your-repository-url> ids_ips
cd ids_ips
```

If you are copying the folder in manually, just `cd` into it:

```bash
cd ~/ids_ips
```

Install the Python dependencies (all pure-Python wheels from PyPI, so no
compilation — satisfies the portability requirement):

```bash
pip install -r requirements.txt --break-system-packages
```

> If `pip` warns that scripts are installed outside `PATH`, you can ignore it for
> this project, or add `~/.local/bin` to your `PATH`.

---

## 4. Find your network interface

The capture engine needs the name of the interface on the isolated LAN. List
your interfaces:

```bash
ip addr
```

Look for the adapter on the `192.168.56.0/24` network — it is commonly
`enp0s8`, `eth1`, or similar (the **second** adapter; the first is usually NAT
for internet access). Note the name.

Set a static IP on that interface for the monitor node (example uses `enp0s8`).
This is the address the attacker will scan, since the monitor also hosts the
target services:

```bash
sudo ip addr add 192.168.56.20/24 dev enp0s8
sudo ip link set enp0s8 up
```

---

## 5. Configure the system

All tunable values live in `config/config.yaml`. Open it:

```bash
nano config/config.yaml
```

The fields you are most likely to change:

```yaml
capture:
  interface: "enp0s8"          # <-- set to YOUR LAN interface from Section 4

detection:
  time_window_seconds: 10      # sliding window for flow aggregation
  unique_port_threshold: 15    # Stage Two: ports before a source is "scanning"
  connection_rate_threshold: 20  # Stage Three: conn/sec before it's an alert

prevention:
  enabled: true                # false = detection-only (no iptables changes)
  block_action: "REJECT"       # REJECT or DROP
```

Save and exit nano with `Ctrl+O`, `Enter`, then `Ctrl+X`.

> **Tuning note.** Lower thresholds detect slower/stealthier scans but risk more
> false positives; higher thresholds do the reverse. For the evaluation, report
> results across a couple of threshold settings to show the trade-off.

---

## 6. Quick start — run the whole system on one node (no Nmap)

This is the fastest way to see everything working and to capture screenshots for
your write-up. It uses the built-in simulator, which feeds synthetic scans
straight into the pipeline.

**Terminal 1 — start the dashboard:**

```bash
cd ~/ids_ips
python3 dashboard/app.py
```

Open a browser on the monitor VM to **http://127.0.0.1:5000**. You should see the
console with empty panels.

**Terminal 2 — generate scans:**

```bash
cd ~/ids_ips
python3 tests/simulate_attack.py --scan SYN  --source 192.168.56.66 --ports 60
python3 tests/simulate_attack.py --scan XMAS --source 192.168.56.99 --ports 50
python3 tests/simulate_attack.py --scan FIN  --source 192.168.56.40 --ports 45
python3 tests/simulate_attack.py --scan NULL --source 192.168.56.41 --ports 45
```

Watch the dashboard: alert count climbs, the attack-type doughnut fills, top
sources populate, and the detection feed streams color-coded scan tags. This
exercises Stages One to Three, persistence, and the UI end to end.

---

## 7. Full evaluation — live network with Nmap

This is the configuration you report in Chapter Five.

### 7.1 Attacker node (Kali Linux)

Attach a second adapter on the same VirtualBox internal network, then:

```bash
sudo ip addr add 192.168.56.66/24 dev eth1
sudo ip link set eth1 up
```

### 7.2 Expose target services on the monitor node

In the two-VM setup the monitor node is also the scan target, so the open
services live on it rather than on a separate VM. On the **monitor node** (you
already gave it `192.168.56.20` in Section 4), expose a couple of services so
there is something for the attacker to scan:

```bash
# a real listening service plus a simple HTTP port, for realistic open ports
sudo apt install -y openssh-server
python3 -m http.server 8080 &
```

That is all the target setup required — no second target VM.

### 7.3 (Optional) Learn a per-source baseline

By default Stage Three uses the fixed `connection_rate_threshold` from the
config. To make detection adaptive — learning each source's *own* normal
connection rate and flagging only genuine deviations — enable the baseline and
run a calibration phase first.

1. In `config/config.yaml`, set `baseline.enabled: true`.
2. With the network running **normal traffic only (no scans)**, calibrate:

```bash
cd ~/ids_ips
sudo python3 -m ids.main --config config/config.yaml --calibrate 300
```

This watches for 300 seconds, computes each source's `mean + k·stddev`
threshold, and writes them to `baseline.json`. You will see a summary like:

```
192.168.56.40   mean=8.20/s  std=1.10  -> threshold=12.60/s  (n=812)
192.168.56.55   mean=41.0/s  std=2.40  -> threshold=50.6/s   (n=1190)
```

Note how a busy host gets a higher threshold than a quiet one — that is the
point. A fixed threshold would either false-positive on the busy host or miss
slow scans on the quiet one.

> **Critical:** calibrate on clean traffic. If a scan runs during calibration,
> its high rate inflates the learned "normal" baseline. Tune sensitivity with
> `baseline.k_sigma` (higher = stricter, fewer false positives).

Once `baseline.json` exists and `baseline.enabled: true`, the live run in 7.4
automatically uses the learned per-source thresholds. Sources never seen during
calibration (such as a brand-new attacker IP) fall back to the configured floor.

### 7.4 Start the IDS/IPS on the monitor node

Run as **root** so the engine can open a raw socket and edit `iptables`:

```bash
cd ~/ids_ips
sudo python3 -m ids.main --config config/config.yaml
```

It logs whether it is using `baseline=loaded` or `baseline=fixed-threshold`.
You should see `Capturing on enp0s8 ...`. Start the dashboard in another
terminal (`python3 dashboard/app.py`).

### 7.5 Launch scans from the attacker

Run each scan type from the Kali node against the monitor node (`192.168.56.20`),
which is hosting the target services:

```bash
sudo nmap -sS 192.168.56.20      # SYN scan
sudo nmap -sF 192.168.56.20      # FIN scan
sudo nmap -sN 192.168.56.20      # NULL scan
sudo nmap -sX 192.168.56.20      # XMAS scan
```

Each scan should trigger a detection on the monitor node within the
response-latency target. The attacker will find its traffic REJECTed shortly
after detection. To vary scan rate (for the standard-rate vs slow-rate
scenarios), use Nmap timing templates, e.g. `-T2` (slow) or `-T4` (fast), and
the `--scan-delay` option.

### 7.6 Verify the block on the monitor node

```bash
sudo iptables -L IDS_IPS -n --line-numbers
```

You should see REJECT and hashlimit rules for the attacker's IP. Click
**Unblock** on the dashboard (or use the API below) to remove them without
restarting the engine — demonstrating reversible, proportionate intervention.

```bash
curl -X POST http://127.0.0.1:5000/api/unblock \
  -H "Content-Type: application/json" \
  -d '{"source_ip":"192.168.56.66"}'
```

---

## 8. Collecting performance metrics

The engine samples throughput, detection-to-block latency, and memory every few
seconds into the `metrics` table. After a run, export everything for analysis:

```bash
# Dump the whole database to CSV files for your appendix / charts
python3 - <<'PY'
import sqlite3, csv
con = sqlite3.connect("ids_ips.db")
for table in ["flows", "alerts", "blocked_ips", "metrics"]:
    rows = con.execute(f"SELECT * FROM {table}").fetchall()
    cols = [d[0] for d in con.execute(f"SELECT * FROM {table} LIMIT 1").description]
    with open(f"{table}.csv", "w", newline="") as f:
        w = csv.writer(f); w.writerow(cols); w.writerows(rows)
    print(f"wrote {table}.csv ({len(rows)} rows)")
PY
```

From `alerts.csv` you can compute detection accuracy (precision, recall,
F1-score) by comparing detected events against the scans you actually launched;
from `metrics.csv` you get throughput, latency, and memory footprint to check
against the non-functional targets.

### Computing accuracy

For each scenario, count:
- **True positives (TP):** scans you launched that produced an alert.
- **False positives (FP):** alerts with no corresponding launched scan (e.g.
  from legitimate background traffic).
- **False negatives (FN):** scans you launched that produced no alert.

Then:

```
precision = TP / (TP + FP)
recall    = TP / (TP + FN)
F1        = 2 * precision * recall / (precision + recall)
```

Run each of the eight scenarios (4 scan types × 2 rates) three times and report
the mean with standard deviation.

---

## 9. Running the unit tests

```bash
cd ~/ids_ips
python3 tests/test_detector.py          # built-in runner
# or, if pytest is installed:
python3 -m pytest tests/test_detector.py -v
```

These validate Stage One flag classification (including that a normal SYN-ACK is
*not* flagged) and the Stage Two / Stage Three threshold logic in isolation.

---

## 10. Detection-only (safe) mode

To run the pipeline and dashboard without making any firewall changes — useful
when first testing, or on a node where you do not want to touch `iptables` —
either set `prevention.enabled: false` in the config, or pass the flag:

```bash
sudo python3 -m ids.main --detect-only
```

Alerts and logging still work; no blocking rules are inserted.

---

## 11. Stopping and cleaning up

Stop the engine and dashboard with `Ctrl+C` in their terminals. To remove every
firewall rule the system added (it lives in its own `IDS_IPS` chain, so your
other rules are untouched):

```bash
sudo iptables -F IDS_IPS
sudo iptables -D INPUT -j IDS_IPS
sudo iptables -X IDS_IPS
```

To reset the database for a fresh run:

```bash
rm -f ids_ips.db ids_ips.db-wal ids_ips.db-shm
```

---

## 12. Troubleshooting

| Symptom | Likely cause | Fix |
|---------|-------------|-----|
| `Scapy is not installed` | dependencies missing | `pip install -r requirements.txt --break-system-packages` |
| `Operation not permitted` on capture | not running as root | start the engine with `sudo` |
| No packets / no detections on live test | wrong interface | re-check `ip addr`, set the right name in `config.yaml` |
| Detections fire but no block appears | running detection-only, or not root | set `prevention.enabled: true` and run with `sudo` |
| Dashboard shows data but charts are blank | no internet for the chart CDN | expected offline; tables still update. Charts appear once the VM has internet |
| Attacker not blocked though alert raised | block rule in `IDS_IPS` chain not reached | confirm `iptables -L INPUT` shows the jump to `IDS_IPS` near the top |
| Too many / too few alerts | thresholds need tuning | adjust `unique_port_threshold` and `connection_rate_threshold` |

---

## 13. How the code maps to your requirements

| Requirement | Where it lives |
|-------------|----------------|
| FR-01 capture live traffic | `ids/capture.py` |
| FR-02 TCP flag classification (Stage One) | `ids/detector.py` → `classify_flags()` |
| FR-03 port-variation flow aggregation (Stage Two) | `ids/detector.py` → `FlowTracker.observe()` |
| FR-04 connection-rate decision (Stage Three) | `ids/detector.py` → `FlowTracker.observe()` |
| Per-source baseline learning (Stage Three anomaly detection) | `ids/baseline.py`, `Engine.calibrate()`, `--calibrate` |
| FR-05 / FR-06 iptables block + rate limit | `ids/prevention.py` |
| FR-07 structured alert records | `ids/database.py` → `record_alert()` |
| FR-08 SQLite persistence | `ids/database.py` |
| FR-09 monitoring dashboard | `dashboard/app.py`, `dashboard/templates/dashboard.html` |
| FR-10 manual unblock | `/api/unblock` + dashboard button |
| FR-11 configurable thresholds | `config/config.yaml` |
| NFR-07 localhost-only dashboard | `dashboard.host: 127.0.0.1` |
| NFR-09 external config + inline docs | `config/config.yaml`, docstrings throughout |
| NFR-11 reversible prevention | dedicated `IDS_IPS` chain, `unblock()` |

---

*Built to match the lightweight flow-based IDS/IPS design in the project
proposal. Detection-only mode and the simulator let you demonstrate the full
pipeline safely before the live network evaluation.*
