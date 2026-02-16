import shlex
import subprocess
from typing import Dict, List, Optional

import psutil


class ProcessMonitor:
    def __init__(self) -> None:
        self._known = set()

    def snapshot(self) -> Dict[str, List[Dict[str, object]]]:
        processes = []
        current = set()
        for proc in psutil.process_iter(["pid", "name", "cmdline", "create_time", "username"]):
            try:
                info = proc.info
                key = (info.get("pid"), info.get("create_time"))
                current.add(key)
                processes.append(
                    {
                        "pid": info.get("pid"),
                        "name": info.get("name"),
                        "cmdline": info.get("cmdline") or [],
                        "create_time": info.get("create_time"),
                        "username": info.get("username"),
                    }
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        new_processes = [p for p in processes if (p["pid"], p["create_time"]) not in self._known]
        self._known = current

        return {"processes": processes, "new_processes": new_processes}


def get_active_window_title(command: str) -> Optional[str]:
    if not command:
        return None
    try:
        parts = shlex.split(command)
        result = subprocess.run(parts, capture_output=True, text=True, check=False, timeout=1)
        title = result.stdout.strip()
        return title if title else None
    except Exception:
        return None
