"""
prevention.py
-------------
Automated prevention responses (FR-05, FR-06).

On classification of a source as Reconnaissance Activity the engine calls
block(), which inserts:

  1. A per-source rate-limit rule via the iptables 'hashlimit' module
     (throttles traffic during rule propagation -- FR-06), and
  2. A REJECT (or DROP) rule that blocks further traffic from the source
     (FR-05).

All rules are inserted into a dedicated custom chain (IDS_IPS) so they can be
listed, removed individually, or flushed wholesale without disturbing the
host's existing firewall -- supporting reversibility (NFR-11) and the manual
unblock workflow (FR-10).

The module degrades gracefully: if it is not run as root, or iptables is
unavailable, it logs the intended action and continues in a simulated mode so
the rest of the pipeline (detection, alerting, dashboard) still works for
demonstrations and unit tests.
"""

import logging
import shutil
import subprocess

logger = logging.getLogger("ids_ips.prevention")

CHAIN = "IDS_IPS"


class PreventionEngine:
    def __init__(self, enabled=True, block_action="REJECT", rate_limit_pps=10):
        self.enabled = enabled
        self.block_action = block_action.upper()
        self.rate_limit_pps = int(rate_limit_pps)
        self.simulated = False
        self._iptables = shutil.which("iptables")
        if self.enabled:
            self._init_chain()

    # ----------------------------------------------------------------- iptables
    def _run(self, args, check=True):
        """Run an iptables command; fall back to simulated mode on failure."""
        if self._iptables is None:
            self.simulated = True
            logger.warning("[SIMULATED] iptables not found: %s", " ".join(args))
            return None
        cmd = [self._iptables] + args
        try:
            return subprocess.run(
                cmd, check=check, capture_output=True, text=True
            )
        except (subprocess.CalledProcessError, PermissionError) as exc:
            # Most commonly: not running as root.
            self.simulated = True
            logger.warning("[SIMULATED] iptables failed (%s): %s",
                           exc, " ".join(cmd))
            return None

    def _init_chain(self):
        """Create the IDS_IPS chain and hook it into INPUT (idempotent)."""
        # Create chain if absent (-N fails if it exists, so check first with -L).
        exists = self._run(["-L", CHAIN], check=False)
        if exists is None or (exists.returncode != 0):
            self._run(["-N", CHAIN], check=False)
        # Ensure INPUT jumps to our chain exactly once.
        check = self._run(["-C", "INPUT", "-j", CHAIN], check=False)
        if check is None or check.returncode != 0:
            self._run(["-I", "INPUT", "-j", CHAIN], check=False)
        if self.simulated:
            logger.info("Prevention running in SIMULATED mode "
                        "(no real iptables changes).")

    # -------------------------------------------------------------------- block
    def block(self, source_ip):
        """
        Insert rate-limit + block rules for a source.
        Returns a human-readable description of the action taken.
        """
        if not self.enabled:
            return "detection-only (prevention disabled)"

        # 1) Rate limit (FR-06): allow a trickle, drop the burst.
        #    hashlimit caps the source to rate_limit_pps before the block
        #    rule fully takes effect across the stack.
        self._run([
            "-A", CHAIN,
            "-s", source_ip,
            "-m", "hashlimit",
            "--hashlimit-above", f"{self.rate_limit_pps}/sec",
            "--hashlimit-mode", "srcip",
            "--hashlimit-name", "ids_rl",
            "-j", "DROP",
        ], check=False)

        # 2) Block (FR-05): REJECT or DROP all further traffic from the source.
        if self.block_action == "REJECT":
            self._run([
                "-A", CHAIN, "-s", source_ip,
                "-j", "REJECT", "--reject-with", "icmp-port-unreachable",
            ], check=False)
        else:
            self._run(["-A", CHAIN, "-s", source_ip, "-j", "DROP"], check=False)

        mode = "SIMULATED " if self.simulated else ""
        action = f"{mode}iptables {self.block_action} + rate-limit "\
                 f"{self.rate_limit_pps}/sec"
        logger.info("Blocked %s (%s)", source_ip, action)
        return action

    # ------------------------------------------------------------------ unblock
    def unblock(self, source_ip):
        """Remove all rules for a source from the IDS_IPS chain (FR-10, NFR-11)."""
        if not self.enabled:
            return False
        removed = False
        # Delete repeatedly until no matching rule remains.
        for spec in (
            ["-D", CHAIN, "-s", source_ip, "-m", "hashlimit",
             "--hashlimit-above", f"{self.rate_limit_pps}/sec",
             "--hashlimit-mode", "srcip", "--hashlimit-name", "ids_rl",
             "-j", "DROP"],
            ["-D", CHAIN, "-s", source_ip, "-j", "REJECT",
             "--reject-with", "icmp-port-unreachable"],
            ["-D", CHAIN, "-s", source_ip, "-j", "DROP"],
        ):
            res = self._run(spec, check=False)
            if res is not None and res.returncode == 0:
                removed = True
        logger.info("Unblocked %s", source_ip)
        return removed or self.simulated

    def flush(self):
        """Remove every rule we added and unhook the chain (clean teardown)."""
        if not self.enabled:
            return
        self._run(["-F", CHAIN], check=False)
        self._run(["-D", "INPUT", "-j", CHAIN], check=False)
        self._run(["-X", CHAIN], check=False)
        logger.info("Flushed and removed %s chain.", CHAIN)
