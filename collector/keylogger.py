import time
from typing import Dict, Optional

try:
    from pynput import keyboard, mouse
except Exception:  # pragma: no cover
    keyboard = None
    mouse = None


class KeyboardActivityMonitor:
    def __init__(self, enable_keyboard: bool, enable_mouse: bool, store_keystrokes: bool, max_keystrokes: int) -> None:
        self.enable_keyboard = enable_keyboard and keyboard is not None
        self.enable_mouse = enable_mouse and mouse is not None
        self.store_keystrokes = store_keystrokes
        self.max_keystrokes = max(0, int(max_keystrokes))
        self._key_count = 0
        self._mouse_count = 0
        self._last_activity_ts = time.time()
        self._listeners = []
        self._keystrokes = []

    @property
    def last_activity_ts(self) -> float:
        return self._last_activity_ts

    def _touch(self) -> None:
        self._last_activity_ts = time.time()

    def _normalize_key(self, key) -> str:
        if hasattr(key, "char") and key.char:
            return key.char
        name = str(key).replace("Key.", "").upper()
        return f"<{name}>"

    def _on_key(self, key) -> None:
        self._key_count += 1
        if self.store_keystrokes and len(self._keystrokes) < self.max_keystrokes:
            self._keystrokes.append(self._normalize_key(key))
        self._touch()

    def _on_move(self, x, y) -> None:
        self._touch()

    def _on_click(self, x, y, button, pressed) -> None:
        if pressed:
            self._mouse_count += 1
            self._touch()

    def _on_scroll(self, x, y, dx, dy) -> None:
        self._mouse_count += 1
        self._touch()

    def start(self) -> None:
        if self.enable_keyboard:
            listener = keyboard.Listener(on_press=self._on_key)
            listener.daemon = True
            listener.start()
            self._listeners.append(listener)
        if self.enable_mouse:
            listener = mouse.Listener(
                on_move=self._on_move,
                on_click=self._on_click,
                on_scroll=self._on_scroll,
            )
            listener.daemon = True
            listener.start()
            self._listeners.append(listener)

    def stop(self) -> None:
        for listener in self._listeners:
            listener.stop()
        self._listeners = []

    def snapshot(self, interval_seconds: int, window_title: Optional[str]) -> Dict[str, object]:
        data = {
            "key_count": self._key_count,
            "mouse_count": self._mouse_count,
            "interval_seconds": interval_seconds,
            "last_activity_ts": self._last_activity_ts,
            "window_title": window_title,
            "keystrokes_captured": self.store_keystrokes,
        }
        if self.store_keystrokes:
            data["keystrokes"] = "".join(self._keystrokes)
        self._key_count = 0
        self._mouse_count = 0
        self._keystrokes = []
        return data
