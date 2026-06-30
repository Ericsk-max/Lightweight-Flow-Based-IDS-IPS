"""
engine.py
---------
Orchestrates the full pipeline:

    capture -> Stage One (flags) -> Stage Two/Three (FlowTracker)
            -> prevention (iptables) -> persistence (SQLite) -> dashboard

It also runs a lightweight background sampler that records throughput,
average detection-to-block latency, and memory footprint into the metrics
table, providing the data for the non-functional evaluation (NFR-01, NFR-04,
NFR-06).
"""

import logging
import os
import threading
import time

from .capture import CaptureEngine
from .detector import FlowTracker, classify_flags
from .prevention import PreventionEngine
from .database import Database
from .baseline import BaselineModel

logger = logging.getLogger("ids_ips.engine")


class Engine:
    def __init__(self, config):
        self.config = config
        d = config["detection"]
        self.db = Database(config["database"]["path"])

        # ---- load a learned per-source baseline if one exists ----
        bcfg = config.get("baseline", {})
        self.baseline_path = bcfg.get("path", "baseline.json")
        self.baseline = None
        if bcfg.get("enabled", False):
            self.baseline = BaselineModel.load(self.baseline_path)
            if self.baseline is None:
                logger.warning(
                    "Baseline enabled but %s not found. Falling back to the "
                    "fixed connection_rate_threshold. Run --calibrate first.",
                    self.baseline_path,
                )

        self.tracker = FlowTracker(
            time_window_seconds=d["time_window_seconds"],
            unique_port_threshold=d["unique_port_threshold"],
            connection_rate_threshold=d["connection_rate_threshold"],
            whitelist=d.get("whitelist", []),
            baseline=self.baseline,
        )
        self.prevention = PreventionEngine(
            enabled=config["prevention"]["enabled"],
            block_action=config["prevention"]["block_action"],
            rate_limit_pps=config["prevention"]["rate_limit_pps"],
        )
        self.capture = CaptureEngine(
            interface=config["capture"]["interface"],
            bpf_filter=config["capture"]["bpf_filter"],
            promiscuous=config["capture"]["promiscuous"],
        )

        # ---- performance counters (for the metrics sampler) ----
        self._packets = 0           # total packets seen since last sample
        self._latencies = []        # recent detection->block latencies (ms)
        self._counter_lock = threading.Lock()
        self._running = False

    # ------------------------------------------------------------ packet path
    def _on_packet(self, src_ip, dst_port, flags):
        """Called for every captured TCP packet. This is the hot path."""
        with self._counter_lock:
            self._packets += 1

        # ---- Stage One: TCP flag inspection ----
        scan_type = classify_flags(flags)
        if scan_type is None:
            return                              # discard non-scan traffic early

        # Skip sources already blocked (avoid duplicate alerts/rules).
        if self.prevention.enabled and self.db.is_blocked(src_ip):
            return

        # ---- Stages Two & Three ----
        detection = self.tracker.observe(src_ip, dst_port, scan_type)
        if detection is None:
            return                              # not yet Reconnaissance Activity

        t0 = time.time()

        # Persist the flow that triggered the detection.
        flow_id = self.db.record_flow(
            source_ip=detection["source_ip"],
            scan_type=detection["scan_type"],
            unique_dst_ports=detection["unique_dst_ports"],
            connection_rate=detection["connection_rate"],
            packet_count=detection["packet_count"],
            window_start=detection["window_start"],
            window_end=detection["window_end"],
        )

        # Prevention (FR-05/FR-06).
        action = self.prevention.block(detection["source_ip"])

        # Alert + block records.
        alert_id = self.db.record_alert(
            flow_id=flow_id,
            source_ip=detection["source_ip"],
            scan_type=detection["scan_type"],
            unique_dst_ports=detection["unique_dst_ports"],
            connection_rate=detection["connection_rate"],
            prevention_action=action,
        )
        if self.prevention.enabled:
            self.db.record_block(
                alert_id=alert_id,
                source_ip=detection["source_ip"],
                action=self.config["prevention"]["block_action"],
            )

        latency_ms = (time.time() - t0) * 1000.0
        with self._counter_lock:
            self._latencies.append(latency_ms)
            self._latencies = self._latencies[-100:]

        logger.warning(
            "RECON DETECTED src=%s type=%s ports=%d rate=%.1f/s "
            "(baseline %.1f/s) -> %s",
            detection["source_ip"], detection["scan_type"],
            detection["unique_dst_ports"], detection["connection_rate"],
            detection.get("baseline_threshold", self.tracker.rate_threshold),
            action,
        )

    # --------------------------------------------------------- metrics sampler
    def _sample_metrics(self):
        """Background thread: record pps / latency / memory every ~5 s."""
        try:
            import psutil
            proc = psutil.Process(os.getpid())
        except Exception:
            proc = None

        last = time.time()
        while self._running:
            time.sleep(5)
            now = time.time()
            with self._counter_lock:
                pkts = self._packets
                self._packets = 0
                lat = (sum(self._latencies) / len(self._latencies)
                       if self._latencies else 0.0)
            pps = pkts / max(now - last, 1e-6)
            last = now
            mem_mb = (proc.memory_info().rss / (1024 * 1024)
                      if proc else 0.0)
            try:
                self.db.record_metric(round(pps, 1), round(lat, 2),
                                      round(mem_mb, 1))
            except Exception as exc:                # pragma: no cover
                logger.debug("metric write failed: %s", exc)

    # ------------------------------------------------------------------- run
    def run(self):
        self._running = True
        sampler = threading.Thread(target=self._sample_metrics, daemon=True)
        sampler.start()
        logger.info("Engine started. Press Ctrl+C to stop.")
        try:
            self.capture.start(self._on_packet)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()

    # ----------------------------------------------------------- calibration
    def calibrate(self, duration_seconds=300):
        """
        Learn a per-source connection-rate baseline from CLEAN traffic.

        Runs the capture engine for `duration_seconds`, recording each source's
        connection rate WITHOUT detecting or blocking, then computes per-source
        thresholds (mean + k*stddev) and writes them to the baseline file.

        IMPORTANT: run this on normal traffic with NO scans in progress, or the
        scan rates will inflate the learned "normal" baseline.
        """
        bcfg = self.config.get("baseline", {})
        model = BaselineModel(
            k_sigma=bcfg.get("k_sigma", 3.0),
            floor=bcfg.get("floor", self.config["detection"]["connection_rate_threshold"]),
        )

        logger.info("CALIBRATION started for %d seconds. Send only NORMAL "
                    "traffic now (no scans).", duration_seconds)

        deadline = time.time() + duration_seconds

        def _on_cal_packet(src_ip, dst_port, flags):
            if src_ip in self.tracker.whitelist:
                return
            sample = self.tracker.sample_rate(src_ip, dst_port)
            if sample is not None:
                model.observe_rate(sample[0], sample[1])
            if time.time() >= deadline:
                self.capture.stop()

        try:
            self.capture.start(_on_cal_packet)
        except KeyboardInterrupt:
            logger.info("Calibration interrupted early; finalising with data "
                        "collected so far.")

        model.finalise()
        model.save(self.baseline_path)
        logger.info("CALIBRATION complete. Learned baselines:")
        for line in model.summary():
            logger.info("  %s", line)
        return model

    def stop(self):
        self._running = False
        self.capture.stop()
        logger.info("Engine stopped.")

    # exposed for the dashboard's manual-unblock action (FR-10)
    def manual_unblock(self, source_ip):
        self.prevention.unblock(source_ip)
        return self.db.deactivate_block(source_ip)
