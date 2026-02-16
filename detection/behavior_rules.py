from typing import Dict, List


def detect_shell_execution(process_snapshot: Dict[str, object], suspicious: List[str]) -> List[Dict[str, object]]:
    alerts = []
    for proc in process_snapshot.get("new_processes", []):
        name = (proc.get("name") or "").lower()
        if name in suspicious:
            alerts.append(
                {
                    "alert_id": "SHELL_EXECUTION",
                    "severity": "high",
                    "details": f"Suspicious shell executed: {name}",
                    "process": proc,
                }
            )
    return alerts


def detect_rapid_typing(keyboard_activity: Dict[str, object], threshold_per_sec: int) -> List[Dict[str, object]]:
    interval = max(1, int(keyboard_activity.get("interval_seconds", 1)))
    rate = int(keyboard_activity.get("key_count", 0)) / interval
    if rate >= threshold_per_sec:
        return [
            {
                "alert_id": "RAPID_TYPING",
                "severity": "medium",
                "details": f"Rapid typing detected: {rate:.1f} keys/sec",
            }
        ]
    return []


def detect_idle_burst(state: Dict[str, object], keyboard_activity: Dict[str, object], threshold_sec: int, burst_events: int):
    alerts = []
    idle_seconds = int(state.get("idle_seconds", 0))
    if idle_seconds >= threshold_sec:
        state["idle_flag"] = True
        return []
    if state.get("idle_flag"):
        key_count = int(keyboard_activity.get("key_count", 0))
        mouse_count = int(keyboard_activity.get("mouse_count", 0))
        if key_count + mouse_count >= burst_events:
            alerts.append(
                {
                    "alert_id": "IDLE_BURST",
                    "severity": "low",
                    "details": "Idle period followed by burst of activity",
                }
            )
        state["idle_flag"] = False
    return alerts


def detect_repeated_processes(state: Dict[str, object], process_snapshot: Dict[str, object], window_sec: int, count_threshold: int):
    alerts = []
    history = state.setdefault("process_history", [])
    now = float(process_snapshot.get("ts", 0))
    for proc in process_snapshot.get("new_processes", []):
        name = proc.get("name") or ""
        history.append({"ts": now, "name": name})

    history[:] = [item for item in history if now - float(item.get("ts", 0)) <= window_sec]
    history[:] = history[-200:]
    counts = {}
    for item in history:
        name = item["name"]
        counts[name] = counts.get(name, 0) + 1
    for name, count in counts.items():
        if count >= count_threshold:
            alerts.append(
                {
                    "alert_id": "REPEATED_PROCESS",
                    "severity": "medium",
                    "details": f"Repeated process launches: {name} ({count})",
                }
            )
            history.clear()
            break
    return alerts
