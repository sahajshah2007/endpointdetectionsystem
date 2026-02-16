import json
from typing import Dict, Iterator, Any


class SecureLogReader:
    def __init__(self, log_path: str, cipher) -> None:
        self.log_path = log_path
        self.cipher = cipher

    def iter_records(self, verify: bool = True) -> Iterator[Dict[str, Any]]:
        prev_hash = "0"
        try:
            with open(self.log_path, "r", encoding="utf-8") as f:
                for line in f:
                    if not line.strip():
                        continue
                    entry = json.loads(line)
                    if verify and entry.get("prev_hash") != prev_hash:
                        raise ValueError("Log integrity check failed")
                    decrypted = self.cipher.decrypt_dict(entry["data"])
                    record = {
                        "ts": entry["ts"],
                        "type": entry["type"],
                        "data": decrypted,
                    }
                    prev_hash = entry.get("hash", prev_hash)
                    yield record
        except FileNotFoundError:
            return
