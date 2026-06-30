"""
baseline.py
-----------
Per-source connection-rate baseline learning for Stage Three.

Instead of comparing every source against a single fixed threshold, the system
LEARNS what is normal for each individual source IP during a calibration phase
run on clean traffic (no scans), then flags a source only when its connection
rate deviates from ITS OWN learned normal behaviour.

For each source the learned alert threshold is:

        threshold(src) = mean(src) + k * stddev(src)

bounded below by a configured floor so that a very quiet source (whose normal
rate is near zero) cannot produce a near-zero threshold that flags everything.
Sources never seen during calibration fall back to the global floor.

The learned model is a small JSON file so it persists between the calibration
run and the live detection run, and can be inspected or version-controlled for
the evaluation appendix.
"""

import json
import logging
import os
import statistics
from collections import defaultdict

logger = logging.getLogger("ids_ips.baseline")


class BaselineModel:
    """
    Holds per-source rate statistics and the derived thresholds.

    During calibration: call observe_rate(src, rate) repeatedly, then finalise().
    During detection:    call threshold_for(src) to get that source's limit.
    """

    def __init__(self, k_sigma=3.0, floor=20.0):
        self.k_sigma = float(k_sigma)
        self.floor = float(floor)
        # source_ip -> list of observed connection rates (calibration only)
        self._samples = defaultdict(list)
        # source_ip -> {"mean":, "std":, "threshold":, "n":} (after finalise)
        self.thresholds = {}

    # ------------------------------------------------------------ calibration
    def observe_rate(self, source_ip, rate):
        """Record one connection-rate sample for a source (calibration phase)."""
        self._samples[source_ip].append(float(rate))

    def finalise(self):
        """
        Compute mean, stddev and threshold for every source seen during
        calibration. Must be called once calibration sampling is complete.
        """
        self.thresholds = {}
        for src, rates in self._samples.items():
            n = len(rates)
            mean = statistics.mean(rates) if n else 0.0
            # stdev needs >= 2 samples; otherwise treat spread as zero.
            std = statistics.stdev(rates) if n >= 2 else 0.0
            threshold = max(mean + self.k_sigma * std, self.floor)
            self.thresholds[src] = {
                "mean": round(mean, 3),
                "std": round(std, 3),
                "threshold": round(threshold, 3),
                "n": n,
            }
        logger.info("Baseline finalised for %d source(s); floor=%.1f, k=%.1f",
                    len(self.thresholds), self.floor, self.k_sigma)
        return self.thresholds

    # ------------------------------------------------------------- detection
    def threshold_for(self, source_ip):
        """
        Return the learned alert threshold for a source. Sources not seen during
        calibration fall back to the global floor (a safe default).
        """
        entry = self.thresholds.get(source_ip)
        if entry is None:
            return self.floor
        return entry["threshold"]

    def is_learned(self, source_ip):
        return source_ip in self.thresholds

    # ------------------------------------------------------------ persistence
    def save(self, path):
        data = {
            "k_sigma": self.k_sigma,
            "floor": self.floor,
            "thresholds": self.thresholds,
        }
        with open(path, "w") as fh:
            json.dump(data, fh, indent=2)
        logger.info("Baseline model saved to %s", path)

    @classmethod
    def load(cls, path):
        """Load a previously learned baseline. Returns None if the file is absent."""
        if not os.path.exists(path):
            return None
        with open(path, "r") as fh:
            data = json.load(fh)
        model = cls(k_sigma=data.get("k_sigma", 3.0),
                    floor=data.get("floor", 20.0))
        model.thresholds = data.get("thresholds", {})
        logger.info("Baseline model loaded from %s (%d source(s))",
                    path, len(model.thresholds))
        return model

    # ------------------------------------------------------------- reporting
    def summary(self):
        """Human-readable lines describing the learned per-source thresholds."""
        if not self.thresholds:
            return ["(no per-source baselines learned; using floor for all)"]
        lines = []
        for src, e in sorted(self.thresholds.items()):
            lines.append(
                f"{src:<16}  mean={e['mean']:.2f}/s  std={e['std']:.2f}  "
                f"-> threshold={e['threshold']:.2f}/s  (n={e['n']})"
            )
        return lines
