#!/usr/bin/env python3
"""
test_detector.py
----------------
Unit tests for the three-stage detection pipeline. Run with:

    python3 -m pytest tests/test_detector.py -v
        or
    python3 tests/test_detector.py     (uses the built-in runner below)

These tests validate Stage One classification and the Stage Two / Stage Three
threshold logic in isolation, with no network or root required (supports the
unit-testing requirement of the testing paradigm).
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ids.detector import (classify_flags, FlowTracker,
                          SYN, FIN, PSH, URG, ACK)


# ----------------------------------------------------- Stage One: flag classify
def test_classify_syn():
    assert classify_flags(SYN) == "SYN"

def test_classify_null():
    assert classify_flags(0) == "NULL"

def test_classify_fin():
    assert classify_flags(FIN) == "FIN"

def test_classify_xmas():
    assert classify_flags(FIN | PSH | URG) == "XMAS"

def test_synack_is_not_a_scan():
    # A normal handshake reply (SYN+ACK) must NOT be flagged.
    assert classify_flags(SYN | ACK) is None

def test_ack_traffic_ignored():
    assert classify_flags(ACK) is None


# ------------------------------------------- Stage Two/Three: threshold logic
def _tracker():
    # Low thresholds so tests are quick and deterministic.
    return FlowTracker(time_window_seconds=10,
                       unique_port_threshold=5,
                       connection_rate_threshold=10)

def test_below_port_threshold_no_alert():
    t = _tracker()
    # 4 distinct ports, threshold is 5 -> Stage Two not satisfied.
    result = None
    for port in range(4):
        result = t.observe("10.0.0.1", port, "SYN", now=1000.0 + port * 0.001)
    assert result is None

def test_crosses_both_thresholds_alerts():
    t = _tracker()
    # 20 distinct ports in a tiny time span -> high port spread AND high rate.
    alert = None
    base = 2000.0
    for port in range(20):
        r = t.observe("10.0.0.2", port, "SYN", now=base + port * 0.001)
        if r and alert is None:
            alert = r
    assert alert is not None
    assert alert["source_ip"] == "10.0.0.2"
    assert alert["scan_type"] == "SYN"
    assert alert["unique_dst_ports"] > 5

def test_high_ports_but_low_rate_no_alert():
    t = _tracker()
    # 20 distinct ports but spread over 200s -> rate well below threshold.
    result = None
    base = 3000.0
    for port in range(20):
        result = t.observe("10.0.0.3", port, "SYN", now=base + port * 10.0)
    # Old events get pruned by the 10s window, so spread never accumulates.
    assert result is None

def test_whitelist_never_alerts():
    t = FlowTracker(10, 5, 10, whitelist=["10.0.0.9"])
    result = None
    for port in range(50):
        result = t.observe("10.0.0.9", port, "SYN", now=4000.0 + port * 0.001)
    assert result is None

def test_mixed_scan_types_labeled_mixed():
    t = _tracker()
    alert = None
    base = 5000.0
    types = ["SYN", "FIN", "NULL", "XMAS"]
    for i in range(20):
        r = t.observe("10.0.0.4", i, types[i % 4], now=base + i * 0.001)
        if r and alert is None:
            alert = r
    assert alert is not None
    assert alert["scan_type"] == "MIXED"


# ------------------------------------------------ per-source baseline (Stage 3)
def test_baseline_learns_per_source_thresholds():
    from ids.baseline import BaselineModel
    m = BaselineModel(k_sigma=3.0, floor=5.0)
    for r in [1.8, 2.1, 2.0, 1.9, 2.2, 2.0]:
        m.observe_rate("10.0.0.1", r)      # quiet host
    for r in [38, 41, 40, 39, 42, 40]:
        m.observe_rate("10.0.0.2", r)      # busy host
    m.finalise()
    # Busy host gets a much higher threshold than the quiet one.
    assert m.threshold_for("10.0.0.2") > m.threshold_for("10.0.0.1")
    # Unknown host falls back to the floor.
    assert m.threshold_for("10.0.0.9") == 5.0

def test_baseline_save_load_roundtrip(tmp_path_factory=None):
    from ids.baseline import BaselineModel
    import tempfile, os
    m = BaselineModel(k_sigma=3.0, floor=5.0)
    for r in [10, 12, 11, 13, 12]:
        m.observe_rate("10.0.0.5", r)
    m.finalise()
    path = os.path.join(tempfile.gettempdir(), "bl_roundtrip.json")
    m.save(path)
    m2 = BaselineModel.load(path)
    assert m2 is not None
    assert m2.threshold_for("10.0.0.5") == m.threshold_for("10.0.0.5")

def test_baseline_busy_host_not_false_flagged():
    from ids.baseline import BaselineModel
    # Busy host normal at ~40/s; with headroom it should not alert at 40/s.
    m = BaselineModel(k_sigma=4.0, floor=5.0)
    for r in [38, 41, 40, 39, 42, 40]:
        m.observe_rate("10.0.0.2", r)
    m.finalise()
    t = FlowTracker(10, 5, 20, baseline=m, min_packets_for_rate=10)
    alert = None
    base = 9000.0
    for i in range(50):
        r = t.observe("10.0.0.2", i, "SYN", now=base + i * 0.025)  # ~40/s
        if r and alert is None:
            alert = r
    assert alert is None     # within its own baseline -> no false positive

def test_min_packets_guard_prevents_transient_alert():
    # A short burst (below min_packets_for_rate) must not alert even if the
    # transient rate looks high.
    t = FlowTracker(10, 5, 20, min_packets_for_rate=10)
    alert = None
    base = 8000.0
    for i in range(8):   # only 8 packets, below the guard of 10
        r = t.observe("10.0.0.7", i, "SYN", now=base + i * 0.001)
        if r and alert is None:
            alert = r
    assert alert is None


# ----------------------------------------------------------- minimal runner
if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for fn in tests:
        try:
            fn()
            print(f"PASS  {fn.__name__}")
            passed += 1
        except AssertionError as e:
            print(f"FAIL  {fn.__name__}  {e}")
        except Exception as e:
            print(f"ERROR {fn.__name__}  {e!r}")
    print(f"\n{passed}/{len(tests)} tests passed.")
    sys.exit(0 if passed == len(tests) else 1)
