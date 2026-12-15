# Lightweight Flow-Based IDS/IPS

A lightweight, flow-based **Intrusion Detection and Prevention System** for
detecting reconnaissance (port-scanning) attacks on LAN open ports. It uses a
three-stage sequential pipeline — TCP flag inspection → destination port
variation → connection-rate thresholding — then blocks confirmed sources with
`iptables`, logs to SQLite, and shows everything on a real-time dashboard.

## Quick start (one node, no Nmap needed)

```bash
pip install -r requirements.txt --break-system-packages

# Terminal 1: dashboard
python3 dashboard/app.py            # http://127.0.0.1:5000

# Terminal 2: generate a scan
python3 tests/simulate_attack.py --scan SYN --source 192.168.56.66 --ports 60
```

## Live network run

```bash
sudo python3 -m ids.main --config config/config.yaml
# from the Kali attacker node:
sudo nmap -sS 192.168.56.20
```

## Tests

```bash
python3 tests/test_detector.py
```

## Full documentation

See **[docs/GUIDE.md](docs/GUIDE.md)** for the complete setup, evaluation, and
troubleshooting guide, including the VirtualBox testbed, metric collection, and
how each module maps to the project requirements.

## Configuration

All thresholds are in [`config/config.yaml`](config/config.yaml) — no code edits
needed. Set `prevention.enabled: false` for safe detection-only mode.
