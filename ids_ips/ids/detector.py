"""
detector.py
-----------
The three-stage sequential detection pipeline -- the core contribution of the
study (Chapter Two conceptual framework, Chapter Four design).

    Stage One   : TCP flag inspection         -> classify SYN/FIN/NULL/XMAS
    Stage Two   : destination port variation  -> confirm scanning behaviour
    Stage Three : connection-rate thresholding -> final detection decision

Each stage narrows the candidate set passed to the next, so that the
comparatively expensive rate analysis runs only on the small fraction of
traffic already confirmed as suspicious. This sequential filtering is what
gives the pipeline its specificity and its lightweight footprint.

The detector is intentionally stateful but bounded: it keeps a per-source
sliding window of recent packets and prunes anything older than the window,
so memory does not grow without limit (supports NFR-06).
"""

import time
from collections import defaultdict, deque


# TCP flag bit masks (the low byte of the TCP flags field).
FIN = 0x01
SYN = 0x02
RST = 0x04
PSH = 0x08
ACK = 0x10
URG = 0x20


def classify_flags(flags):
    """
    Stage One classifier.

    Returns the scan-type name for a recognised scan signature, or None for
    traffic that does not match any scan pattern (which is discarded early).

      SYN scan  : only SYN set
      FIN scan  : only FIN set
      NULL scan : no flags set at all
      XMAS scan : FIN + PSH + URG set together
    """
    # NULL scan: absolutely no flags.
    if flags == 0:
        return "NULL"
    # SYN scan: SYN set, ACK not set (a real handshake reply would have ACK).
    if (flags & SYN) and not (flags & ACK):
        # Pure SYN (not SYN-ACK) with no FIN/RST is the scan signature.
        if not (flags & (FIN | RST)):
            return "SYN"
    # FIN scan: only FIN set.
    if flags == FIN:
        return "FIN"
    # XMAS scan: FIN, PSH and URG all set.
    if (flags & FIN) and (flags & PSH) and (flags & URG):
        return "XMAS"
    return None


class FlowTracker:
    """
    Maintains a bounded sliding window of suspicious packets per source IP and
    evaluates Stage Two (port spread) and Stage Three (connection rate).

    A "packet event" is a tuple (timestamp, dst_port, scan_type) recorded only
    for packets that already passed Stage One.
    """

    def __init__(self, time_window_seconds, unique_port_threshold,
                 connection_rate_threshold, whitelist=None, baseline=None,
                 min_packets_for_rate=10):
        self.window = float(time_window_seconds)
        self.port_threshold = int(unique_port_threshold)
        # Fixed fallback threshold, used when no baseline model is supplied or a
        # source was never seen during calibration.
        self.rate_threshold = float(connection_rate_threshold)
        self.whitelist = set(whitelist or [])
        # Optional per-source learned baseline (BaselineModel). When present,
        # Stage Three compares each source against ITS OWN learned threshold.
        self.baseline = baseline
        # Require at least this many packets in the window before computing a
        # connection rate, so the estimate is stable (a handful of packets over
        # a tiny span produces a misleadingly high transient rate).
        self.min_packets_for_rate = int(min_packets_for_rate)
        # source_ip -> deque[(ts, dst_port, scan_type)]
        self._events = defaultdict(deque)

    def _prune(self, source_ip, now):
        """Drop events older than the sliding window for one source."""
        dq = self._events[source_ip]
        cutoff = now - self.window
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        if not dq:
            # Free memory for idle sources.
            del self._events[source_ip]

    def observe(self, source_ip, dst_port, scan_type, now=None):
        """
        Record a Stage-One-flagged packet and run Stages Two and Three.

        Returns a detection dict when the source crosses BOTH the port-spread
        and connection-rate thresholds (i.e. classified as Reconnaissance
        Activity), otherwise None.
        """
        if source_ip in self.whitelist:
            return None

        now = now if now is not None else time.time()
        self._events[source_ip].append((now, dst_port, scan_type))
        self._prune(source_ip, now)

        dq = self._events.get(source_ip)
        if not dq:
            return None

        # ---- Stage Two: destination port variation ----
        unique_ports = {p for (_, p, _) in dq}
        if len(unique_ports) <= self.port_threshold:
            # Not enough port spread: log as low-priority, do not escalate.
            return None

        # ---- Stage Three: connection-rate thresholding ----
        # Require a minimum number of packets so the rate estimate is stable;
        # a few packets over a tiny span would otherwise overshoot.
        if len(dq) < self.min_packets_for_rate:
            return None
        span = max(dq[-1][0] - dq[0][0], 1e-6)   # avoid div-by-zero
        connection_rate = len(dq) / span
        # Per-source learned threshold if a baseline is loaded, else the fixed
        # configured threshold. This is the "established baseline" comparison.
        if self.baseline is not None:
            rate_limit = self.baseline.threshold_for(source_ip)
        else:
            rate_limit = self.rate_threshold
        if connection_rate <= rate_limit:
            return None

        # Both thresholds crossed -> Reconnaissance Activity.
        scan_types = {s for (_, _, s) in dq}
        dominant = (next(iter(scan_types)) if len(scan_types) == 1 else "MIXED")

        detection = {
            "source_ip": source_ip,
            "scan_type": dominant,
            "unique_dst_ports": len(unique_ports),
            "connection_rate": round(connection_rate, 2),
            "baseline_threshold": round(rate_limit, 2),
            "packet_count": len(dq),
            "window_start": dq[0][0],
            "window_end": dq[-1][0],
        }
        # Reset this source's window so we don't re-alert on every subsequent
        # packet; the next full window must build up again.
        self._events.pop(source_ip, None)
        return detection

    def active_source_count(self):
        return len(self._events)

    # --------------------------------------------------------- calibration
    def sample_rate(self, source_ip, dst_port, now=None):
        """
        Calibration-mode observation. Unlike observe(), this does NOT gate on
        scan flags or port spread: it records EVERY packet for a source and
        returns that source's current connection rate over the window, so the
        baseline learns normal behaviour for all hosts (not just scanners).

        Returns (source_ip, connection_rate) for the caller to feed into the
        BaselineModel, or None if not enough data yet.
        """
        now = now if now is not None else time.time()
        self._events[source_ip].append((now, dst_port, None))
        self._prune(source_ip, now)
        dq = self._events.get(source_ip)
        if not dq or len(dq) < 2:
            return None
        span = max(dq[-1][0] - dq[0][0], 1e-6)
        rate = len(dq) / span
        return source_ip, rate
