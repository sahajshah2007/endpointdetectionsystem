import time
from typing import Dict


class SessionTracker:
    def __init__(self, activity_source, idle_threshold_seconds: int = 60) -> None:
        self.activity_source = activity_source
        self.idle_threshold_seconds = idle_threshold_seconds
        self._start_ts = time.time()

    def snapshot(self, now: float) -> Dict[str, object]:
        idle_seconds = max(0, now - self.activity_source.last_activity_ts)
        return {
            "session_uptime_sec": max(0, now - self._start_ts),
            "idle_seconds": idle_seconds,
            "is_idle": idle_seconds >= self.idle_threshold_seconds,
        }
