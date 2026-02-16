import hashlib
import json
import os
import time
from typing import Any, Dict, Optional


class SecureLogWriter:
    def __init__(self, log_path: str, cipher, rotation_mb: int, retention_days: int) -> None:
        self.log_path = log_path
        self.cipher = cipher
        self.rotation_mb = rotation_mb
        self.retention_days = retention_days
        os.makedirs(os.path.dirname(log_path), exist_ok=True)
        self._prev_hash = self._load_last_hash()

    def _load_last_hash(self) -> str:
        if not os.path.exists(self.log_path):
            return "0"
        try:
            with open(self.log_path, "r", encoding="utf-8") as f:
                last_line = ""
                for line in f:
                    if line.strip():
                        last_line = line
            if not last_line:
                return "0"
            data = json.loads(last_line)
            return data.get("hash", "0")
        except Exception:
            return "0"

    def _hash_record(self, record: Dict[str, Any]) -> str:
        payload = f"{record['prev_hash']}|{record['ts']}|{record['type']}|{record['data']}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _rotate_if_needed(self) -> None:
        if not os.path.exists(self.log_path):
            return
        size_mb = os.path.getsize(self.log_path) / (1024 * 1024)
        if size_mb < self.rotation_mb:
            return
        ts = time.strftime("%Y%m%d%H%M%S", time.gmtime())
        rotated = f"{self.log_path}.{ts}"
        os.rename(self.log_path, rotated)
        self._prev_hash = "0"

    def _apply_retention(self) -> None:
        if self.retention_days <= 0:
            return
        base_dir = os.path.dirname(self.log_path)
        now = time.time()
        for name in os.listdir(base_dir):
            if not name.startswith(os.path.basename(self.log_path)):
                continue
            path = os.path.join(base_dir, name)
            try:
                age_days = (now - os.path.getmtime(path)) / 86400
                if age_days > self.retention_days:
                    os.remove(path)
            except OSError:
                continue

    def write_record(self, record_type: str, data: Dict[str, Any]) -> None:
        payload = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "schema_version": 1,
            "type": record_type,
            "data": self.cipher.encrypt_dict(data),
            "prev_hash": self._prev_hash,
        }
        payload["hash"] = self._hash_record(payload)
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(payload) + "\n")
        self._prev_hash = payload["hash"]
        self._rotate_if_needed()
        self._apply_retention()
