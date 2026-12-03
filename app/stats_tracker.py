"""
QuMail Stats Tracker
Thread-safe in-memory tracker for email send/decrypt success & failure rates.
"""

import threading
import time


class StatsTracker:
    def __init__(self):
        self._lock = threading.Lock()
        self._start_time = time.time()
        self.sends_total = 0
        self.sends_ok = 0
        self.sends_fail = 0
        self.decrypts_total = 0
        self.decrypts_ok = 0
        self.decrypts_fail = 0
        # Store last 20 individual errors for the log
        self.recent_errors: list[dict] = []

    # ── Record send result ─────────────────────────────────────────────────────
    def record_send(self, success: bool, message: str = ""):
        with self._lock:
            self.sends_total += 1
            if success:
                self.sends_ok += 1
            else:
                self.sends_fail += 1
                self._add_error("send", message)

    # ── Record decrypt result ──────────────────────────────────────────────────
    def record_decrypt(self, success: bool, message: str = ""):
        with self._lock:
            self.decrypts_total += 1
            if success:
                self.decrypts_ok += 1
            else:
                self.decrypts_fail += 1
                self._add_error("decrypt", message)

    # ── Internal ───────────────────────────────────────────────────────────────
    def _add_error(self, op: str, message: str):
        self.recent_errors.append({
            "op": op,
            "message": message[:200],
            "timestamp": time.strftime("%H:%M:%S"),
        })
        if len(self.recent_errors) > 20:
            self.recent_errors.pop(0)

    # ── Snapshot for API ───────────────────────────────────────────────────────
    def snapshot(self) -> dict:
        with self._lock:
            def pct(fail, total):
                return round((fail / total) * 100, 1) if total else 0.0

            uptime_secs = int(time.time() - self._start_time)
            h, rem = divmod(uptime_secs, 3600)
            m, s = divmod(rem, 60)

            return {
                "uptime": f"{h:02d}:{m:02d}:{s:02d}",
                "sends": {
                    "total": self.sends_total,
                    "success": self.sends_ok,
                    "failure": self.sends_fail,
                    "error_pct": pct(self.sends_fail, self.sends_total),
                },
                "decrypts": {
                    "total": self.decrypts_total,
                    "success": self.decrypts_ok,
                    "failure": self.decrypts_fail,
                    "error_pct": pct(self.decrypts_fail, self.decrypts_total),
                },
                "overall": {
                    "total": self.sends_total + self.decrypts_total,
                    "failure": self.sends_fail + self.decrypts_fail,
                    "error_pct": pct(
                        self.sends_fail + self.decrypts_fail,
                        self.sends_total + self.decrypts_total,
                    ),
                },
                "recent_errors": list(reversed(self.recent_errors)),
            }


# ── Global singleton ───────────────────────────────────────────────────────────
_instance: StatsTracker | None = None


def get_stats() -> StatsTracker:
    global _instance
    if _instance is None:
        _instance = StatsTracker()
    return _instance
