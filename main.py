import json
import os
import signal
import sys
import time
from typing import Any, Dict

import yaml

from collector.collector_manager import CollectorManager
from security.key_manager import load_or_create_key
from security.encryption import FernetCipher
from storage.log_writer import SecureLogWriter


def load_config(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def main() -> int:
    config_path = os.environ.get("ENDPOINT_MONITOR_CONFIG", "config/config.yaml")
    config = load_config(config_path)

    key = load_or_create_key(config["app"]["key_path"])
    cipher = FernetCipher(key)

    log_writer = SecureLogWriter(
        log_path=config["app"]["log_path"],
        cipher=cipher,
        rotation_mb=int(config["app"]["rotation_mb"]),
        retention_days=int(config["app"]["retention_days"]),
    )

    manager = CollectorManager(config, log_writer)

    running = {"value": True}

    def handle_signal(signum, frame):
        running["value"] = False
        manager.stop()

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    manager.start()

    while running["value"]:
        manager.collect_once()
        time.sleep(manager.interval_seconds)

    return 0


if __name__ == "__main__":
    sys.exit(main())
