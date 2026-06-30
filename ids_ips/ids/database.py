"""
database.py
-----------
SQLite persistence layer for the IDS/IPS (FR-08).

Implements the four-table schema from the Chapter Four design (Figure 4.7):

    flows        -- aggregated per-source flow records (Stage Two output)
    alerts       -- confirmed Reconnaissance Activity events (Stage Three output)
    blocked_ips  -- prevention actions taken, with an 'active' flag for unblock
    metrics      -- periodic performance samples (throughput, latency, memory)

Relationships:
    flows (1) --< alerts (1) --< blocked_ips
The cascade captures: a suspicious flow -> an alert -> a blocking action.

The module is deliberately thread-safe (check_same_thread=False + a lock)
because the capture/detection engine and the Flask dashboard read/write the
same database file from different threads/processes.
"""

import sqlite3
import threading
import time
from contextlib import contextmanager


SCHEMA = """
CREATE TABLE IF NOT EXISTS flows (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    source_ip           TEXT    NOT NULL,
    scan_type           TEXT,                 -- SYN | FIN | NULL | XMAS | MIXED
    unique_dst_ports    INTEGER NOT NULL,     -- Stage Two metric
    connection_rate     REAL    NOT NULL,     -- Stage Three metric (conn/sec)
    packet_count        INTEGER NOT NULL,
    window_start        REAL    NOT NULL,     -- epoch seconds
    window_end          REAL    NOT NULL,
    created_at          REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id             INTEGER,              -- FK -> flows.id
    source_ip           TEXT    NOT NULL,
    scan_type           TEXT    NOT NULL,
    unique_dst_ports    INTEGER NOT NULL,
    connection_rate     REAL    NOT NULL,
    prevention_action   TEXT,                 -- e.g. "iptables REJECT + rate-limit"
    detected_at         REAL    NOT NULL,
    FOREIGN KEY (flow_id) REFERENCES flows(id)
);

CREATE TABLE IF NOT EXISTS blocked_ips (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id            INTEGER,              -- FK -> alerts.id
    source_ip           TEXT    NOT NULL,
    action              TEXT    NOT NULL,     -- REJECT | DROP
    blocked_at          REAL    NOT NULL,
    unblocked_at        REAL,                 -- NULL while active
    active              INTEGER NOT NULL DEFAULT 1,  -- 1 = active, 0 = removed
    FOREIGN KEY (alert_id) REFERENCES alerts(id)
);

CREATE TABLE IF NOT EXISTS metrics (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    pps                 REAL,                 -- packets per second processed
    avg_latency_ms      REAL,                 -- capture -> block latency
    memory_mb           REAL,                 -- resident memory footprint
    sampled_at          REAL    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_source   ON alerts(source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_time     ON alerts(detected_at);
CREATE INDEX IF NOT EXISTS idx_blocked_active  ON blocked_ips(active);
"""


class Database:
    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()
        # check_same_thread=False: connection shared across engine + dashboard.
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        # WAL improves concurrent read/write (dashboard reads while engine writes).
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    @contextmanager
    def _cursor(self):
        """Lock-guarded cursor; commits on success, rolls back on error."""
        with self._lock:
            cur = self._conn.cursor()
            try:
                yield cur
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
            finally:
                cur.close()

    # ---------------------------------------------------------------- writes
    def record_flow(self, source_ip, scan_type, unique_dst_ports,
                    connection_rate, packet_count, window_start, window_end):
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO flows
                   (source_ip, scan_type, unique_dst_ports, connection_rate,
                    packet_count, window_start, window_end, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (source_ip, scan_type, unique_dst_ports, connection_rate,
                 packet_count, window_start, window_end, time.time()),
            )
            return cur.lastrowid

    def record_alert(self, flow_id, source_ip, scan_type, unique_dst_ports,
                     connection_rate, prevention_action):
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO alerts
                   (flow_id, source_ip, scan_type, unique_dst_ports,
                    connection_rate, prevention_action, detected_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (flow_id, source_ip, scan_type, unique_dst_ports,
                 connection_rate, prevention_action, time.time()),
            )
            return cur.lastrowid

    def record_block(self, alert_id, source_ip, action):
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO blocked_ips
                   (alert_id, source_ip, action, blocked_at, active)
                   VALUES (?, ?, ?, ?, 1)""",
                (alert_id, source_ip, action, time.time()),
            )
            return cur.lastrowid

    def record_metric(self, pps, avg_latency_ms, memory_mb):
        with self._cursor() as cur:
            cur.execute(
                """INSERT INTO metrics (pps, avg_latency_ms, memory_mb, sampled_at)
                   VALUES (?, ?, ?, ?)""",
                (pps, avg_latency_ms, memory_mb, time.time()),
            )

    def deactivate_block(self, source_ip):
        """Mark all active blocks for a source as removed (manual unblock, FR-10)."""
        with self._cursor() as cur:
            cur.execute(
                """UPDATE blocked_ips
                   SET active = 0, unblocked_at = ?
                   WHERE source_ip = ? AND active = 1""",
                (time.time(), source_ip),
            )
            return cur.rowcount

    # ----------------------------------------------------------------- reads
    def is_blocked(self, source_ip):
        with self._cursor() as cur:
            cur.execute(
                "SELECT 1 FROM blocked_ips WHERE source_ip = ? AND active = 1 LIMIT 1",
                (source_ip,),
            )
            return cur.fetchone() is not None

    def get_active_blocks(self):
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM blocked_ips WHERE active = 1 ORDER BY blocked_at DESC"
            )
            return [dict(r) for r in cur.fetchall()]

    def get_recent_alerts(self, limit=100):
        with self._cursor() as cur:
            cur.execute(
                "SELECT * FROM alerts ORDER BY detected_at DESC LIMIT ?", (limit,)
            )
            return [dict(r) for r in cur.fetchall()]

    def get_alert_count(self):
        with self._cursor() as cur:
            cur.execute("SELECT COUNT(*) AS c FROM alerts")
            return cur.fetchone()["c"]

    def get_scan_type_distribution(self):
        with self._cursor() as cur:
            cur.execute(
                "SELECT scan_type, COUNT(*) AS c FROM alerts GROUP BY scan_type"
            )
            return {r["scan_type"]: r["c"] for r in cur.fetchall()}

    def get_top_sources(self, limit=10):
        with self._cursor() as cur:
            cur.execute(
                """SELECT source_ip, COUNT(*) AS hits
                   FROM alerts GROUP BY source_ip
                   ORDER BY hits DESC LIMIT ?""",
                (limit,),
            )
            return [dict(r) for r in cur.fetchall()]

    def get_rate_timeline(self, limit=50):
        with self._cursor() as cur:
            cur.execute(
                """SELECT detected_at, connection_rate
                   FROM alerts ORDER BY detected_at DESC LIMIT ?""",
                (limit,),
            )
            rows = [dict(r) for r in cur.fetchall()]
            return list(reversed(rows))

    def get_latest_metric(self):
        with self._cursor() as cur:
            cur.execute("SELECT * FROM metrics ORDER BY sampled_at DESC LIMIT 1")
            row = cur.fetchone()
            return dict(row) if row else None

    def close(self):
        with self._lock:
            self._conn.close()
