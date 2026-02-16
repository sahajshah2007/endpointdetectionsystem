import datetime
from typing import Dict, List, Any

from detection.behavior_rules import (
    detect_shell_execution,
    detect_rapid_typing,
    detect_idle_burst,
    detect_repeated_processes,
)
from detection.mitre_mapping import MITRE_MAPPING


class AnomalyDetector:
    def __init__(self, config: Dict[str, Any]) -> None:
        self.config = config
        self.thresholds = config.get("thresholds", {})
        self.state = {"idle_flag": False}

    def analyze(self, logs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        alerts: List[Dict[str, Any]] = []
        for entry in logs:
            ts = entry.get("ts")
            try:
                event_ts = datetime.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
            except Exception:
                event_ts = 0.0
            record_type = entry.get("type")
            data = entry.get("data", {})
            if record_type == "process_snapshot":
                alerts.extend(
                    detect_shell_execution(
                        data,
                        [n.lower() for n in self.thresholds.get("suspicious_process_names", [])],
                    )
                )
                alerts.extend(
                    detect_repeated_processes(
                        self.state,
                        {"new_processes": data.get("new_processes", []), "ts": event_ts},
                        self.thresholds.get("repeated_process_window_sec", 60),
                        self.thresholds.get("repeated_process_count", 5),
                    )
                )
            elif record_type == "keyboard_activity":
                alerts.extend(
                    detect_rapid_typing(
                        data,
                        self.thresholds.get("rapid_typing_per_sec", 12),
                    )
                )
                alerts.extend(
                    detect_idle_burst(
                        self.state,
                        data,
                        self.thresholds.get("idle_burst_threshold_sec", 300),
                        self.thresholds.get("idle_to_active_burst_events", 40),
                    )
                )
            elif record_type == "session_activity":
                self.state["idle_seconds"] = data.get("idle_seconds", 0)
        return alerts

    def generate_report(self, logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        alerts = self.analyze(logs)
        summary = {
            "total_events": len(logs),
            "total_alerts": len(alerts),
            "generated_at": datetime.datetime.utcnow().isoformat() + "Z",
        }
        if self.config.get("reporting", {}).get("include_mitre_mapping"):
            for alert in alerts:
                mapping = MITRE_MAPPING.get(alert.get("alert_id"))
                if mapping:
                    alert["mitre"] = mapping
        recommendations = []
        if self.config.get("reporting", {}).get("include_recommendations"):
            if any(a["alert_id"] == "SHELL_EXECUTION" for a in alerts):
                recommendations.append("Consider alerting on unusual shell usage by non-admin users.")
            if any(a["alert_id"] == "RAPID_TYPING" for a in alerts):
                recommendations.append("Tune rapid-typing thresholds to match baseline user behavior.")
            if any(a["alert_id"] == "IDLE_BURST" for a in alerts):
                recommendations.append("Correlate idle bursts with new process launches for context.")
            if any(a["alert_id"] == "REPEATED_PROCESS" for a in alerts):
                recommendations.append("Monitor process spawn loops and enforce rate limits.")

        return {
            "summary": summary,
            "alerts": alerts,
            "recommendations": recommendations,
        }

    def render_text_report(self, report: Dict[str, Any]) -> str:
        lines = []
        summary = report.get("summary", {})
        lines.append("Detection Report")
        lines.append("================")
        lines.append(f"Generated: {summary.get('generated_at')}")
        lines.append(f"Total Events: {summary.get('total_events')}")
        lines.append(f"Total Alerts: {summary.get('total_alerts')}")
        lines.append("")
        lines.append("Alerts:")
        for alert in report.get("alerts", []):
            lines.append(f"- {alert.get('alert_id')} ({alert.get('severity')}): {alert.get('details')}")
        lines.append("")
        lines.append("Recommendations:")
        for rec in report.get("recommendations", []):
            lines.append(f"- {rec}")
        return "\n".join(lines)
