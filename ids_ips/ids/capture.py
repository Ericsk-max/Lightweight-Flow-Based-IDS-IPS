"""
capture.py
----------
Live packet capture engine (FR-01).

Uses Scapy's sniff() to read packets from the monitoring interface in real
time, with no packet-mirroring hardware required. For every captured TCP
packet it extracts the minimal fields the pipeline needs -- source IP,
destination port, and the TCP flag byte -- and hands them to a callback.

Keeping extraction this thin (no payload inspection) is what allows the
capture path to stay lightweight and avoid deep-packet-inspection overhead.
"""

import logging

logger = logging.getLogger("ids_ips.capture")

try:
    from scapy.all import sniff, TCP, IP
    SCAPY_AVAILABLE = True
except Exception:  # pragma: no cover - import guard for environments w/o scapy
    SCAPY_AVAILABLE = False


class CaptureEngine:
    def __init__(self, interface, bpf_filter="tcp", promiscuous=True):
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.promiscuous = promiscuous
        self._stop = False

    def _handle(self, packet, callback):
        """Extract (src_ip, dst_port, flags) from a TCP/IP packet."""
        if not packet.haslayer(TCP) or not packet.haslayer(IP):
            return
        ip = packet[IP]
        tcp = packet[TCP]
        try:
            flags = int(tcp.flags)          # numeric flag byte
        except (TypeError, ValueError):
            flags = int(tcp.flags.value) if hasattr(tcp.flags, "value") else 0
        callback(ip.src, int(tcp.dport), flags)

    def start(self, callback):
        """
        Begin sniffing. For each TCP packet, callback(src_ip, dst_port, flags)
        is invoked. Blocks until stop() is called or the process is interrupted.
        """
        if not SCAPY_AVAILABLE:
            raise RuntimeError(
                "Scapy is not installed. Install with: "
                "pip install scapy --break-system-packages"
            )
        logger.info("Capturing on %s (filter=%r, promisc=%s)",
                    self.interface, self.bpf_filter, self.promiscuous)
        sniff(
            iface=self.interface,
            filter=self.bpf_filter,
            prn=lambda pkt: self._handle(pkt, callback),
            store=False,                    # do not keep packets in memory
            promisc=self.promiscuous,
            stop_filter=lambda _: self._stop,
        )

    def stop(self):
        self._stop = True
