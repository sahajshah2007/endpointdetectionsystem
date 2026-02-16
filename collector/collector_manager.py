import time
from typing import Dict

from collector.keylogger import KeyboardActivityMonitor
from collector.process_monitor import ProcessMonitor, get_active_window_title
from collector.session_tracker import SessionTracker


class CollectorManager:
    def __init__(self, config: Dict[str, object], log_writer) -> None:
        self.config = config
        self.log_writer = log_writer
        self.interval_seconds = int(config["collection"]["interval_seconds"])

        collection_cfg = config["collection"]
        self.keyboard_monitor = KeyboardActivityMonitor(
            enable_keyboard=collection_cfg.get("enable_keyboard_activity", True),
            enable_mouse=collection_cfg.get("enable_mouse_activity", True),
            store_keystrokes=collection_cfg.get("store_keystrokes", False),
            max_keystrokes=collection_cfg.get("keystroke_max_len", 512),
        )
        self.process_monitor = ProcessMonitor() if collection_cfg.get("enable_process_monitor", True) else None
        self.session_tracker = SessionTracker(self.keyboard_monitor) if collection_cfg.get("enable_session_tracker", True) else None
        self.active_window_command = collection_cfg.get("active_window_command")
        self._running = False

    def start(self) -> None:
        self._running = True
        self.keyboard_monitor.start()

    def stop(self) -> None:
        self._running = False
        self.keyboard_monitor.stop()

    def collect_once(self) -> None:
        if not self._running:
            return
        now = time.time()
        window_title = get_active_window_title(self.active_window_command)

        if self.session_tracker:
            data = self.session_tracker.snapshot(now)
            self.log_writer.write_record("session_activity", data)

        if self.keyboard_monitor:
            data = self.keyboard_monitor.snapshot(self.interval_seconds, window_title)
            self.log_writer.write_record("keyboard_activity", data)

        if self.process_monitor:
            data = self.process_monitor.snapshot()
            data["window_title"] = window_title
            self.log_writer.write_record("process_snapshot", data)
