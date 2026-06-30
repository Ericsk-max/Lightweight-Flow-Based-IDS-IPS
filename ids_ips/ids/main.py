#!/usr/bin/env python3
"""
main.py
-------
Entry point for the IDS/IPS detection engine.

Usage:
    sudo python3 -m ids.main --config config/config.yaml

Run as root so the capture engine can open a raw socket and the prevention
engine can modify iptables. Use --detect-only to override the config and run
without making any firewall changes (safe for first tests).
"""

import argparse
import logging
import sys

import yaml

from .engine import Engine


def load_config(path):
    with open(path, "r") as fh:
        return yaml.safe_load(fh)


def setup_logging(cfg):
    level = getattr(logging, cfg.get("logging", {}).get("level", "INFO").upper(),
                    logging.INFO)
    handlers = [logging.StreamHandler(sys.stdout)]
    logfile = cfg.get("logging", {}).get("file")
    if logfile:
        handlers.append(logging.FileHandler(logfile))
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        handlers=handlers,
    )


def main():
    parser = argparse.ArgumentParser(
        description="Lightweight flow-based IDS/IPS for LAN reconnaissance detection."
    )
    parser.add_argument("--config", default="config/config.yaml",
                        help="Path to the YAML configuration file.")
    parser.add_argument("--interface", help="Override the capture interface.")
    parser.add_argument("--detect-only", action="store_true",
                        help="Disable prevention (no iptables changes).")
    parser.add_argument("--calibrate", type=int, metavar="SECONDS", nargs="?",
                        const=300,
                        help="Learn the per-source baseline from clean traffic "
                             "for SECONDS (default 300), then exit. Run this "
                             "with NO scans in progress before live detection.")
    args = parser.parse_args()

    cfg = load_config(args.config)
    if args.interface:
        cfg["capture"]["interface"] = args.interface
    if args.detect_only:
        cfg["prevention"]["enabled"] = False

    setup_logging(cfg)
    log = logging.getLogger("ids_ips")
    log.info("Loaded config from %s", args.config)

    engine = Engine(cfg)

    if args.calibrate is not None:
        log.info("Running in CALIBRATION mode for %d seconds.", args.calibrate)
        engine.calibrate(duration_seconds=args.calibrate)
        return

    log.info("Interface=%s  prevention=%s  baseline=%s",
             cfg["capture"]["interface"], cfg["prevention"]["enabled"],
             "loaded" if engine.baseline else "fixed-threshold")
    engine.run()


if __name__ == "__main__":
    main()
