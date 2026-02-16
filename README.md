# Endpoint Monitoring & Secure Logging Tool

A Python-based endpoint monitoring and secure logging tool designed for defensive security research in controlled lab environments. It collects limited telemetry, encrypts logs at rest, applies RBAC for access, and generates detection reports mapped to MITRE ATT&CK.

## Features

- Endpoint telemetry: keyboard and mouse activity counts, keystroke capture, process snapshots, session idle tracking
- Secure logging: AES/Fernet encryption, authenticated log integrity chain, JSONL storage
- RBAC: admin and analyst roles with PBKDF2 password hashing
- Detection: suspicious shells, rapid typing bursts, idle-to-active spikes, repeated process starts
- Reporting: alerts, summary, MITRE ATT&CK mapping, and SIEM JSON export

## Architecture

```
+-------------------+       +----------------------+       +-------------------+
| Collector Manager | ----> | Secure Log Writer    | ----> | Encrypted Log File |
| - Keyboard/Mouse  |       | - Fernet encrypt     |       | - JSONL records    |
| - Process Monitor |       | - Hash chain         |       | - Rotation/ret.    |
| - Session Tracker |       +----------------------+       +-------------------+
+---------+---------+
          |
          v
+-------------------+       +----------------------+       +-------------------+
| Log Reader        | ----> | Detection Engine     | ----> | Reports / Alerts  |
| - Decrypt/verify  |       | - Rules + MITRE map  |       | - JSON/text       |
+-------------------+       +----------------------+       +-------------------+
```

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Platform note: `pynput` requires a local desktop session for input event capture. In headless environments, disable keyboard and mouse activity in [config/config.yaml](config/config.yaml).

## Quick Start

```bash
python cli.py start
python cli.py view-logs
python cli.py generate-report
python cli.py stop
```

Default lab credentials (change in config for real use):

- admin / admin123
- analyst / analyst123

## CLI Commands

- `python cli.py start`
- `python cli.py stop`
- `python cli.py view-logs`
- `python cli.py generate-report`
- `python cli.py decrypt-logs`

## Security and Ethical Use

This tool is for defensive research in controlled lab environments only. It can capture raw keystrokes when enabled and encrypts all telemetry. Do not deploy on systems without explicit permission and written authorization.

## Sample Output

Encrypted log line (JSONL):

```json
{"ts":"2026-02-16T12:00:05Z","schema_version":1,"type":"process_snapshot","data":"gAAAAABl...","hash":"b63c...","prev_hash":"0"}
```

Alert example:

```json
{"alert_id":"RAPID_TYPING","severity":"medium","details":"Rapid typing detected: 18 keys/sec"}
```

Report excerpt:

```
Detections: 3
- RAPID_TYPING (medium)
- SHELL_EXECUTION (high)
- IDLE_BURST (low)
```

## SOC Use Cases

- Validate EDR detections for command shell activity
- Baseline user activity for anomaly detection tuning
- Generate telemetry for interview-ready detection projects

## Future Improvements

- Add OS-native active window detection across platforms
- Extend to network telemetry and file integrity monitoring
- Integrate with real SIEM ingestion pipelines

