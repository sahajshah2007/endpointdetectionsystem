import argparse
import json
import os
import signal
import subprocess
import sys
from getpass import getpass
from typing import Any, Dict

import yaml

from detection.anomaly_detector import AnomalyDetector
from detection.mitre_mapping import MITRE_MAPPING
from security.auth import authenticate_user
from storage.log_reader import SecureLogReader
from security.key_manager import load_or_create_key
from security.encryption import FernetCipher

PID_PATH = ".run/collector.pid"


def load_config(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def ensure_run_dir() -> None:
    os.makedirs(os.path.dirname(PID_PATH), exist_ok=True)


def start_collector(config_path: str) -> None:
    ensure_run_dir()
    if os.path.exists(PID_PATH):
        print("Collector already running.")
        return
    cmd = [sys.executable, "main.py"]
    env = os.environ.copy()
    env["ENDPOINT_MONITOR_CONFIG"] = config_path
    proc = subprocess.Popen(cmd, env=env)
    with open(PID_PATH, "w", encoding="utf-8") as f:
        f.write(str(proc.pid))
    print(f"Collector started with PID {proc.pid}.")


def stop_collector() -> None:
    if not os.path.exists(PID_PATH):
        print("Collector is not running.")
        return
    with open(PID_PATH, "r", encoding="utf-8") as f:
        pid = int(f.read().strip())
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    os.remove(PID_PATH)
    print("Collector stopped.")


def prompt_user(config: Dict[str, Any]) -> Dict[str, Any]:
    username = input("Username: ").strip()
    password = getpass("Password: ")
    user = authenticate_user(username, password, config["rbac"]["users"])
    if not user:
        print("Authentication failed.")
        sys.exit(1)
    return user


def build_reader(config: Dict[str, Any]) -> SecureLogReader:
    key = load_or_create_key(config["app"]["key_path"])
    cipher = FernetCipher(key)
    return SecureLogReader(config["app"]["log_path"], cipher)


def view_logs(config: Dict[str, Any]) -> None:
    user = prompt_user(config)
    if "view" not in user["permissions"]:
        print("Permission denied.")
        return
    reader = build_reader(config)
    for record in reader.iter_records():
        print(json.dumps(record, indent=2))


def decrypt_logs(config: Dict[str, Any]) -> None:
    user = prompt_user(config)
    if "decrypt" not in user["permissions"]:
        print("Permission denied.")
        return
    reader = build_reader(config)
    out_path = os.path.join(config["app"]["report_path"], "decrypted_logs.jsonl")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        for record in reader.iter_records():
            f.write(json.dumps(record) + "\n")
    print(f"Decrypted logs written to {out_path}.")


def generate_report(config: Dict[str, Any]) -> None:
    user = prompt_user(config)
    if "report" not in user["permissions"]:
        print("Permission denied.")
        return
    reader = build_reader(config)
    logs = list(reader.iter_records())
    detector = AnomalyDetector(config)
    report = detector.generate_report(logs)

    os.makedirs(config["app"]["report_path"], exist_ok=True)
    report_path = os.path.join(config["app"]["report_path"], "detection_report.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    text_path = os.path.join(config["app"]["report_path"], "detection_report.txt")
    with open(text_path, "w", encoding="utf-8") as f:
        f.write(detector.render_text_report(report))

    if config.get("reporting", {}).get("export_siem_json"):
        siem_path = os.path.join(config["app"]["report_path"], "siem_export.json")
        with open(siem_path, "w", encoding="utf-8") as f:
            json.dump(report.get("alerts", []), f, indent=2)

    print(f"Report generated at {report_path}.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Endpoint Monitor CLI")
    parser.add_argument(
        "--config",
        default="config/config.yaml",
        help="Path to config file",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("start")
    sub.add_parser("stop")
    sub.add_parser("view-logs")
    sub.add_parser("decrypt-logs")
    sub.add_parser("generate-report")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    config = load_config(args.config)

    if args.command == "start":
        start_collector(args.config)
    elif args.command == "stop":
        stop_collector()
    elif args.command == "view-logs":
        view_logs(config)
    elif args.command == "decrypt-logs":
        decrypt_logs(config)
    elif args.command == "generate-report":
        generate_report(config)

    return 0


if __name__ == "__main__":
    sys.exit(main())
