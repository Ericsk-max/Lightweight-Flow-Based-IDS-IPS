#!/usr/bin/env python3
"""
simulate_attack.py
------------------
Feeds synthetic scan traffic straight into the detection pipeline, so you can
exercise and demo the whole system (detection -> alert -> DB -> dashboard)
WITHOUT root, raw sockets, or a second VM.

This is a convenience/test harness. In the real evaluation you generate
traffic with Nmap from the Kali attacker node (see the guide) and let the
capture engine pick it up over the network. This script bypasses capture and
calls the engine's packet handler directly.

Usage:
    python3 tests/simulate_attack.py --config config/config.yaml --scan SYN
    python3 tests/simulate_attack.py --scan XMAS --source 192.168.56.50
"""

import argparse
import os
import random
import sys
import time

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ids.engine import Engine          # noqa: E402
from ids.detector import SYN, FIN, PSH, URG  # noqa: E402

FLAGS = {
    "SYN":  SYN,
    "FIN":  FIN,
    "NULL": 0,
    "XMAS": FIN | PSH | URG,
}


def main():
    ap = argparse.ArgumentParser(description="Synthetic scan generator for the IDS/IPS.")
    ap.add_argument("--config", default="config/config.yaml")
    ap.add_argument("--scan", choices=list(FLAGS), default="SYN")
    ap.add_argument("--source", default="192.168.56.66")
    ap.add_argument("--ports", type=int, default=60,
                    help="Number of distinct destination ports to sweep.")
    ap.add_argument("--delay", type=float, default=0.01,
                    help="Seconds between packets (lower = higher rate).")
    args = ap.parse_args()

    cfg = yaml.safe_load(open(args.config))
    cfg["prevention"]["enabled"] = False   # demo: no iptables changes needed
    import logging
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(message)s")

    engine = Engine(cfg)
    flags = FLAGS[args.scan]

    print(f"Simulating a {args.scan} scan from {args.source} across "
          f"{args.ports} ports...")
    for i in range(args.ports):
        dst_port = random.randint(1, 65535)
        engine._on_packet(args.source, dst_port, flags)
        time.sleep(args.delay)

    alerts = engine.db.get_recent_alerts(limit=5)
    print(f"\nDone. {engine.db.get_alert_count()} total alert(s) in the database.")
    for a in alerts:
        print(f"  [{a['scan_type']}] {a['source_ip']} "
              f"ports={a['unique_dst_ports']} rate={a['connection_rate']}/s "
              f"-> {a['prevention_action']}")
    print("\nStart the dashboard to see these live:  python3 dashboard/app.py")


if __name__ == "__main__":
    main()
