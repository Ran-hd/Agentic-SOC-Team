"""
Report LLM Agent for an Agentic SOC project.

What it does:
- Reads detector and agent pipeline results from SQLite
- Writes one SOC-style incident report for every decision
- Writes a notification message when notification is required
- Optionally sends the notification by email if SMTP is configured
- Stores report metadata in SQLite and keeps a JSONL compatibility export

Important:
- This script does NOT decide the verdict.
- This script does NOT execute firewall or containment actions.
- The LLM is only used to write human-readable SOC text.
- If the LLM fails, deterministic template reports/notifications are still created.

Supported LLM modes:
1. mock
   - No API key needed.
   - Uses deterministic template reports only.

2. openai_compatible
   - Works with APIs that expose a /chat/completions style endpoint.

3. ollama
   - Works with a local Ollama server using /api/chat.

Configuration:
- LLM settings are read from llm_config.json or environment variables.
- Report/email settings are read from report_llm_config.json or environment variables.
- Environment variables override config files.
"""

import json
import os
import re
import smtplib
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from soc_db import connect_db, init_db, json_dumps, json_loads, utc_now_iso


# ==========================
# PATH CONFIGURATION
# ==========================

PROJECT_DIR = Path(__file__).resolve().parent

OUTPUT_FILE = PROJECT_DIR / "report_llm_findings.jsonl"
LLM_CONFIG_FILE = PROJECT_DIR / "llm_config.json"
REPORT_CONFIG_FILE = PROJECT_DIR / "report_llm_config.json"

REPORTS_DIR = PROJECT_DIR / "reports"
NOTIFICATIONS_DIR = PROJECT_DIR / "notifications"


# ==========================
# DEFAULT CONFIGURATION
# ==========================

DEFAULT_LLM_CONFIG = {
    # mock = template reports only, useful for testing
    # openai_compatible = POST to /chat/completions
    # ollama = POST to /api/chat
    "llm_provider": "mock",

    # For openai_compatible: examples are a cloud API base URL or a local server base URL.
    # For ollama: usually http://localhost:11434
    "llm_base_url": "",

    # Do not hard-code real API keys in this file. Use environment variables or llm_config.json.
    "llm_api_key": "",

    # Set this to the model name used by your provider/local server.
    "llm_model": "",

    "temperature": 0.2,
    "request_timeout_seconds": 90,
    "max_reports_to_generate": 50,
    "overwrite_output_file": True,

    # If the LLM call fails, write a template report instead of stopping.
    "fallback_to_template_on_error": True,
}

DEFAULT_REPORT_CONFIG = {
    "reports_dir": str(REPORTS_DIR),
    "notifications_dir": str(NOTIFICATIONS_DIR),
    "force_regenerate_reports": False,

    # Email sending is OFF by default. The script will still write notification text files.
    "send_email": False,
    "email_subject_prefix": "[AI SOC]",
    "analyst_email": "",
    "from_email": "",

    # SMTP settings. Keep real SMTP passwords out of Git.
    "smtp_host": "",
    "smtp_port": 587,
    "smtp_username": "",
    "smtp_password": "",
    "smtp_use_tls": True,
}


# ==========================
# BASIC HELPERS
# ==========================

def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def read_json_file(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}

    with path.open("r", encoding="utf-8", errors="replace") as file:
        return json.load(file)


def write_jsonl(path: Path, records: Iterable[Dict[str, Any]], overwrite: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = "w" if overwrite else "a"

    with path.open(mode, encoding="utf-8") as file:
        for record in records:
            file.write(json.dumps(record, ensure_ascii=False) + "\n")


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def env_or_config(config: Dict[str, Any], env_name: str, config_name: str, default: Any) -> Any:
    value = os.getenv(env_name)
    if value is not None and value != "":
        return value
    return config.get(config_name, default)


def env_bool_or_config(config: Dict[str, Any], env_name: str, config_name: str, default: bool) -> bool:
    value = os.getenv(env_name)
    if value is None or value == "":
        return bool(config.get(config_name, default))
    return value.strip().lower() in {"1", "true", "yes", "y", "on"}


def env_int_or_config(config: Dict[str, Any], env_name: str, config_name: str, default: int) -> int:
    value = os.getenv(env_name)
    if value is None or value == "":
        value = config.get(config_name, default)
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def env_float_or_config(config: Dict[str, Any], env_name: str, config_name: str, default: float) -> float:
    value = os.getenv(env_name)
    if value is None or value == "":
        value = config.get(config_name, default)
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def safe_filename(value: str, max_length: int = 120) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-._")
    if not cleaned:
        cleaned = "incident"
    return cleaned[:max_length]


def as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "y", "on"}
    return bool(value)


def ensure_string_list(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    if value is None:
        return []
    return [str(value)]


def load_config() -> Dict[str, Any]:
    llm_file_config: Dict[str, Any] = {}
    report_file_config: Dict[str, Any] = {}

    if LLM_CONFIG_FILE.exists():
        try:
            llm_file_config = read_json_file(LLM_CONFIG_FILE)
        except json.JSONDecodeError:
            print(f"[!] Could not parse {LLM_CONFIG_FILE}. Using defaults/env only for LLM config.")

    if REPORT_CONFIG_FILE.exists():
        try:
            report_file_config = read_json_file(REPORT_CONFIG_FILE)
        except json.JSONDecodeError:
            print(f"[!] Could not parse {REPORT_CONFIG_FILE}. Using defaults/env only for report config.")

    llm_merged = dict(DEFAULT_LLM_CONFIG)
    llm_merged.update(llm_file_config)

    report_merged = dict(DEFAULT_REPORT_CONFIG)
    report_merged.update(report_file_config)

    final_config = {
        "llm_provider": env_or_config(llm_merged, "LLM_PROVIDER", "llm_provider", DEFAULT_LLM_CONFIG["llm_provider"]).lower(),
        "llm_base_url": env_or_config(llm_merged, "LLM_BASE_URL", "llm_base_url", DEFAULT_LLM_CONFIG["llm_base_url"]),
        "llm_api_key": env_or_config(llm_merged, "LLM_API_KEY", "llm_api_key", DEFAULT_LLM_CONFIG["llm_api_key"]),
        "llm_model": env_or_config(llm_merged, "LLM_MODEL", "llm_model", DEFAULT_LLM_CONFIG["llm_model"]),
        "temperature": env_float_or_config(llm_merged, "LLM_TEMPERATURE", "temperature", DEFAULT_LLM_CONFIG["temperature"]),
        "request_timeout_seconds": env_int_or_config(llm_merged, "LLM_TIMEOUT_SECONDS", "request_timeout_seconds", DEFAULT_LLM_CONFIG["request_timeout_seconds"]),
        "max_reports_to_generate": env_int_or_config(llm_merged, "MAX_REPORTS_TO_GENERATE", "max_reports_to_generate", DEFAULT_LLM_CONFIG["max_reports_to_generate"]),
        "overwrite_output_file": env_bool_or_config(llm_merged, "OVERWRITE_REPORT_LLM_OUTPUT", "overwrite_output_file", DEFAULT_LLM_CONFIG["overwrite_output_file"]),
        "fallback_to_template_on_error": env_bool_or_config(llm_merged, "FALLBACK_TO_TEMPLATE_ON_ERROR", "fallback_to_template_on_error", DEFAULT_LLM_CONFIG["fallback_to_template_on_error"]),

        "reports_dir": Path(env_or_config(report_merged, "REPORTS_DIR", "reports_dir", DEFAULT_REPORT_CONFIG["reports_dir"])),
        "notifications_dir": Path(env_or_config(report_merged, "NOTIFICATIONS_DIR", "notifications_dir", DEFAULT_REPORT_CONFIG["notifications_dir"])),
        "force_regenerate_reports": env_bool_or_config(report_merged, "FORCE_REGENERATE_REPORTS", "force_regenerate_reports", DEFAULT_REPORT_CONFIG["force_regenerate_reports"]),
        "send_email": env_bool_or_config(report_merged, "SEND_EMAIL", "send_email", DEFAULT_REPORT_CONFIG["send_email"]),
        "email_subject_prefix": env_or_config(report_merged, "EMAIL_SUBJECT_PREFIX", "email_subject_prefix", DEFAULT_REPORT_CONFIG["email_subject_prefix"]),
        "analyst_email": env_or_config(report_merged, "ANALYST_EMAIL", "analyst_email", DEFAULT_REPORT_CONFIG["analyst_email"]),
        "from_email": env_or_config(report_merged, "FROM_EMAIL", "from_email", DEFAULT_REPORT_CONFIG["from_email"]),
        "smtp_host": env_or_config(report_merged, "SMTP_HOST", "smtp_host", DEFAULT_REPORT_CONFIG["smtp_host"]),
        "smtp_port": env_int_or_config(report_merged, "SMTP_PORT", "smtp_port", DEFAULT_REPORT_CONFIG["smtp_port"]),
        "smtp_username": env_or_config(report_merged, "SMTP_USERNAME", "smtp_username", DEFAULT_REPORT_CONFIG["smtp_username"]),
        "smtp_password": env_or_config(report_merged, "SMTP_PASSWORD", "smtp_password", DEFAULT_REPORT_CONFIG["smtp_password"]),
        "smtp_use_tls": env_bool_or_config(report_merged, "SMTP_USE_TLS", "smtp_use_tls", DEFAULT_REPORT_CONFIG["smtp_use_tls"]),
    }

    if final_config["llm_provider"] == "ollama":
        final_config["llm_base_url"] = final_config["llm_base_url"] or "http://localhost:11434"
        final_config["llm_model"] = final_config["llm_model"] or "llama3.1"

    return final_config


# ==========================
# SQLITE INPUT LOADING
# ==========================

def load_report_inputs(
    connection: Any,
    limit: int,
    force_regenerate: bool,
) -> Tuple[List[Dict[str, Any]], int, int]:
    rows = connection.execute(
        """
        SELECT
            alerts.alert_id,
            alerts.alert_json,
            baseline_findings.finding_json AS baseline_finding_json,
            knowledge_findings.finding_json AS knowledge_finding_json,
            decision_findings.decision_json,
            reports.alert_id AS existing_report_id
        FROM alerts
        LEFT JOIN baseline_findings ON baseline_findings.alert_id = alerts.alert_id
        LEFT JOIN knowledge_findings ON knowledge_findings.alert_id = alerts.alert_id
        LEFT JOIN decision_findings ON decision_findings.alert_id = alerts.alert_id
        LEFT JOIN reports ON reports.alert_id = alerts.alert_id
        ORDER BY alerts.created_at, alerts.alert_id
        """
    ).fetchall()

    report_inputs = []
    skipped_existing = 0
    for row in rows:
        if row["existing_report_id"] is not None and not force_regenerate:
            skipped_existing += 1
            continue

        alert = json_loads(row["alert_json"])
        if not isinstance(alert, dict):
            print(f"[!] Skipped {row['alert_id']}: invalid alert_json in SQLite")
            continue

        if limit <= 0 or len(report_inputs) < limit:
            baseline_finding = json_loads(row["baseline_finding_json"])
            knowledge_finding = json_loads(row["knowledge_finding_json"])
            decision_finding = json_loads(row["decision_json"])
            report_inputs.append({
                "alert_id": row["alert_id"],
                "alert": alert,
                "baseline_finding": baseline_finding if isinstance(baseline_finding, dict) else None,
                "knowledge_finding": knowledge_finding if isinstance(knowledge_finding, dict) else None,
                "decision_finding": decision_finding if isinstance(decision_finding, dict) else None,
            })

    return report_inputs, len(rows), skipped_existing


def load_response_actions(connection: Any, alert_id: str) -> List[Dict[str, Any]]:
    actions = []
    rows = connection.execute(
        "SELECT result_json FROM response_actions WHERE alert_id = ? ORDER BY id",
        (alert_id,),
    ).fetchall()
    for row in rows:
        action = json_loads(row["result_json"])
        if isinstance(action, dict):
            actions.append(action)
    return actions


def load_all_database_reports(connection: Any) -> List[Dict[str, Any]]:
    report_records = []
    rows = connection.execute(
        "SELECT report_json FROM reports ORDER BY id"
    ).fetchall()
    for row in rows:
        report = json_loads(row["report_json"])
        if isinstance(report, dict):
            report_records.append(report)
    return report_records


# ==========================
# DATA REDUCTION
# ==========================

def keep_first(items: Any, limit: int = 20) -> Any:
    if isinstance(items, list):
        return items[:limit]
    return items


def reduce_alert_for_report(alert: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not alert:
        return None

    edge_context = alert.get("edge_context", {})

    return {
        "alert_id": alert.get("alert_id"),
        "detector_type": alert.get("detector_type"),
        "node": alert.get("node"),
        "priority_score": alert.get("priority_score"),
        "decision_logic": alert.get("decision_logic"),
        "window": alert.get("window", {}),
        "triggers": alert.get("triggers", []),
        "graph_metrics": alert.get("graph_metrics", {}),
        "behavior_features": alert.get("behavior_features", {}),
        "node_context": {
            "ports": keep_first(alert.get("node_context", {}).get("ports", []), 30),
            "protocols": keep_first(alert.get("node_context", {}).get("protocols", []), 30),
            "domains": keep_first(alert.get("node_context", {}).get("domains", []), 30),
            "http_hosts": keep_first(alert.get("node_context", {}).get("http_hosts", []), 30),
            "log_types": keep_first(alert.get("node_context", {}).get("log_types", []), 20),
        },
        "neighbors": {
            "outgoing_destinations": keep_first(alert.get("neighbors", {}).get("outgoing_destinations", []), 20),
            "incoming_sources": keep_first(alert.get("neighbors", {}).get("incoming_sources", []), 20),
        },
        "edge_context": {
            "top_outgoing_edges": keep_first(edge_context.get("top_outgoing_edges", []), 5),
            "top_incoming_edges": keep_first(edge_context.get("top_incoming_edges", []), 5),
            "suspicious_outgoing_edges": keep_first(edge_context.get("suspicious_outgoing_edges", []), 5),
            "suspicious_incoming_edges": keep_first(edge_context.get("suspicious_incoming_edges", []), 5),
        },
    }


def reduce_agent_finding(finding: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not finding:
        return None

    return {
        "type": finding.get("type"),
        "input_alert_id": finding.get("input_alert_id"),
        "node": finding.get("node"),
        "analysis_source": finding.get("analysis_source"),
        "llm_error": finding.get("llm_error"),
        "baseline_available": finding.get("baseline_available"),
        "baseline_status": finding.get("baseline_status"),
        "knowledge_finding_available": finding.get("knowledge_finding_available"),
        "related_history_count": finding.get("related_history_count"),
        "analysis": finding.get("analysis", {}),
        "decision": finding.get("decision", {}),
    }


def reduce_response_action(action: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "action_id": action.get("action_id"),
        "input_alert_id": action.get("input_alert_id"),
        "node": action.get("node"),
        "dry_run": action.get("dry_run"),
        "requested_action": action.get("requested_action", {}),
        "status": action.get("status"),
        "executed": action.get("executed"),
        "report_required": action.get("report_required"),
        "notification_required": action.get("notification_required"),
        "target_system": action.get("target_system"),
        "target_alias": action.get("target_alias"),
        "result_message": action.get("result_message"),
        "executor_error": action.get("executor_error"),
        "rollback_available": action.get("rollback_available"),
        "rollback_action": action.get("rollback_action"),
    }


# ==========================
# NOTIFICATION LOGIC
# ==========================

def notification_required(decision_finding: Dict[str, Any], response_actions: List[Dict[str, Any]]) -> bool:
    decision = decision_finding.get("decision", {})

    if as_bool(decision.get("notification_required")):
        return True

    if as_bool(decision.get("should_notify_analyst")):
        return True

    for action in response_actions:
        requested_action = action.get("requested_action", {})
        action_type = str(requested_action.get("action_type", "")).lower()
        status = str(action.get("status", "")).lower()

        if action_type == "notify_analyst":
            return True

        if action.get("executed") is True:
            return True

        if "failed" in status or "error" in status or "unsupported" in status:
            return True

    return False


# ==========================
# TEMPLATE FALLBACKS
# ==========================

def bullet_list(items: List[str], empty_text: str = "None provided.") -> str:
    if not items:
        return f"- {empty_text}"
    return "\n".join(f"- {item}" for item in items)


def format_action_summary(response_actions: List[Dict[str, Any]]) -> str:
    if not response_actions:
        return "No response action record was available."

    lines = []
    for action in response_actions:
        requested_action = action.get("requested_action", {})
        action_type = requested_action.get("action_type", "unknown")
        target_value = requested_action.get("target_value", "")
        status = action.get("status", "unknown")
        dry_run = action.get("dry_run")
        executed = action.get("executed")
        result_message = action.get("result_message", "")

        lines.append(
            f"- Action: `{action_type}` | Target: `{target_value}` | "
            f"Status: `{status}` | Executed: `{executed}` | Dry run: `{dry_run}`"
        )
        if result_message:
            lines.append(f"  - Result: {result_message}")

    return "\n".join(lines)


def build_template_report(
    alert: Optional[Dict[str, Any]],
    baseline_finding: Optional[Dict[str, Any]],
    knowledge_finding: Optional[Dict[str, Any]],
    decision_finding: Dict[str, Any],
    response_actions: List[Dict[str, Any]],
) -> str:
    decision = decision_finding.get("decision", {})
    alert_id = decision_finding.get("input_alert_id") or decision.get("alert_id", "unknown")
    node = decision_finding.get("node") or decision.get("node", "unknown")

    baseline_analysis = (baseline_finding or {}).get("analysis", {})
    knowledge_analysis = (knowledge_finding or {}).get("analysis", {})

    suspicion_evidence = ensure_string_list(decision.get("evidence_supporting_suspicion"))
    benign_evidence = ensure_string_list(decision.get("evidence_supporting_benign"))
    uncertainties = ensure_string_list(decision.get("key_uncertainties"))
    recommended_steps = ensure_string_list(decision.get("recommended_next_steps"))
    calibration = decision.get("calibration", {}) if isinstance(decision.get("calibration"), dict) else {}
    calibration_adjustments = ensure_string_list(calibration.get("adjustments"))

    alert_window = (alert or {}).get("window", {})
    window_start = alert_window.get("window_start", "unknown")
    window_end = alert_window.get("window_end", "unknown")

    triggers = (alert or {}).get("triggers", [])
    trigger_lines = []
    for trigger in triggers:
        trigger_lines.append(
            f"- {trigger.get('id', 'unknown')}: {trigger.get('description', '')} "
            f"(observed={trigger.get('observed_value')}, threshold={trigger.get('threshold_value')})"
        )

    if not trigger_lines:
        trigger_lines.append("- No trigger details were available.")

    return f"""# SOC Incident Report

## 1. Executive Summary
An alert was reviewed by the Agentic SOC pipeline for host `{node}`. The final decision was **{decision.get('final_verdict', 'unknown')}** with **{decision.get('severity', 'unknown')}** severity and **{decision.get('confidence', 'unknown')}** confidence.

## 2. Alert Information
- Alert ID: `{alert_id}`
- Node/IP: `{node}`
- Window Start: `{window_start}`
- Window End: `{window_end}`
- Detector Priority Score: `{(alert or {}).get('priority_score', 'unknown')}`

## 3. Detector Evidence
{chr(10).join(trigger_lines)}

## 4. Baseline Agent Summary
{decision.get('baseline_summary') or baseline_analysis.get('baseline_based_assessment') or 'Baseline Agent summary was not available.'}

## 5. Knowledge Agent Summary
{decision.get('knowledge_summary') or knowledge_analysis.get('knowledge_based_assessment') or 'Knowledge Agent summary was not available.'}

## 6. History Summary
{decision.get('history_summary') or 'History summary was not available.'}

## 7. Final Decision
- Final Verdict: **{decision.get('final_verdict', 'unknown')}**
- Severity: **{decision.get('severity', 'unknown')}**
- Confidence: **{decision.get('confidence', 'unknown')}**
- Notify Analyst: `{decision.get('should_notify_analyst', False)}`
- Trigger Response: `{decision.get('should_trigger_response', False)}`
- Recommended Response Type: `{decision.get('recommended_response_type', 'unknown')}`
- Calibration Baseline Strength: `{calibration.get('baseline_strength', 'not available')}`
- Calibration Direction: `{calibration.get('direction_context', 'not available')}`
- Calibration Adjustments: `{'; '.join(calibration_adjustments) if calibration_adjustments else 'None'}`

## 8. Evidence Supporting Suspicion
{bullet_list(suspicion_evidence)}

## 9. Evidence Supporting Benign Classification
{bullet_list(benign_evidence)}

## 10. Key Uncertainties
{bullet_list(uncertainties)}

## 11. Response Executor Result
{format_action_summary(response_actions)}

## 12. Final Reasoning
{decision.get('final_reasoning_summary') or 'No final reasoning summary was provided.'}

## 13. Recommended Next Steps
{bullet_list(recommended_steps)}

## 14. Report Generation Note
This report was generated from structured SOC pipeline outputs. If the Report Writer LLM was unavailable, this deterministic template was used as a fallback.
""".strip() + "\n"


def build_template_notification(
    decision_finding: Dict[str, Any],
    response_actions: List[Dict[str, Any]],
    subject_prefix: str,
) -> Tuple[str, str]:
    decision = decision_finding.get("decision", {})
    alert_id = decision_finding.get("input_alert_id") or decision.get("alert_id", "unknown")
    node = decision_finding.get("node") or decision.get("node", "unknown")
    severity = decision.get("severity", "unknown")
    verdict = decision.get("final_verdict", "unknown")
    confidence = decision.get("confidence", "unknown")

    subject = f"{subject_prefix} {str(severity).upper()} incident for {node}: {verdict}"

    body = f"""AI SOC Notification

Alert ID: {alert_id}
Node/IP: {node}
Final Verdict: {verdict}
Severity: {severity}
Confidence: {confidence}

Reasoning Summary:
{decision.get('final_reasoning_summary', 'No reasoning summary was provided.')}

Response Executor Result:
{format_action_summary(response_actions)}

Recommended Next Steps:
{bullet_list(ensure_string_list(decision.get('recommended_next_steps')))}
""".strip() + "\n"

    return subject, body


# ==========================
# LLM REPORT GENERATION
# ==========================

def build_messages(
    alert: Optional[Dict[str, Any]],
    baseline_finding: Optional[Dict[str, Any]],
    knowledge_finding: Optional[Dict[str, Any]],
    decision_finding: Dict[str, Any],
    response_actions: List[Dict[str, Any]],
) -> List[Dict[str, str]]:
    action_summary = format_action_summary(response_actions)

    system_prompt = """
You are the Report Writer LLM Agent in an Agentic SOC system.

Your job is to convert structured SOC pipeline outputs into a clear, detailed, human-readable SOC incident report and a concise analyst notification message.

Hard rules:
- Do NOT change the final verdict, severity, confidence, action status, target IP, target domain, or executor result.
- Do NOT invent evidence that is not provided.
- Do NOT claim that an action was executed unless the Response Executor result says executed=true.
- Do NOT hide benign evidence or suspicious evidence. Include both when provided.
- If the response executor says dry_run=true, explicitly state that the action was simulated/not actually executed.
- If the recommended response is outside the current system capabilities, clearly state that manual analyst action is required.
- If no containment action was executed, clearly state that no containment action was executed.
- Write professionally, like a SOC analyst report.
- The report must be useful even for benign or no-action incidents.
- The notification must be shorter than the report, but it must still include the action taken/executor outcome.
- Return only valid JSON. No markdown outside JSON.

Markdown style rules:
- Do NOT write the whole report as paragraphs.
- Do NOT compress many key/value details into one long sentence.
- Use a mix of markdown tables, bullet lists, and short paragraphs.
- Use markdown tables for identity/status fields such as alert ID, node, verdict, severity, confidence, and executor action status.
- Use bullet lists for evidence, observed activity, baseline details, knowledge details, uncertainties, and next steps.
- Use one short paragraph only for the Executive Summary and final interpretation.
- Keep headings easy to scan.
- Prefer labels like **Field:** value in bullets when a table would be too wide.

MANDATORY report structure:
Your report_markdown MUST use these exact headings in this exact order.
For each heading, follow the required formatting type.

# SOC Incident Report: <alert id>

## 1. Executive Summary
Formatting: one short paragraph, maximum 4 sentences.
Must include: alert ID, affected host/node, final verdict, severity, confidence, and a one-sentence summary of the action/executor outcome.

## 2. Alert Information
Formatting: markdown table with two columns: Field | Value.
Must include when available:
- Alert ID
- Node/IP
- Detector
- Time Window
- Detector Priority Score
- Trigger Summary

## 3. Key Observed Activity
Formatting: bullet list, grouped by metric type when possible.
Must include the important observed metrics from the alert, such as:
- DNS queries
- total connections
- unique destination IPs
- bytes sent/received
- ports
- protocols
- domains
- HTTP hosts
- graph metrics
- suspicious edges if available
Use only fields that are present.

## 4. Baseline Agent Assessment
Formatting: bullet list with labels.
Must include when available:
- Baseline status/maturity
- Whether behavior was unusual for this device
- Main baseline deviations
- Normal/contextual baseline evidence
- Short interpretation

## 5. Knowledge Agent Assessment
Formatting: bullet list with labels.
Must include when available:
- General suspicion level
- Possible suspicious pattern(s)
- Benign explanation(s)
- Cybersecurity interpretation
- Short interpretation

## 6. Final Decision
Formatting: markdown table with two columns: Decision Field | Value.
Must include:
- Final Verdict
- Severity
- Confidence
- Notify Analyst
- Trigger Response
- Recommended Response Type
- Report Required
- Notification Required

## 7. Evidence Supporting Suspicion
Formatting: bullet list only.
List all provided suspicious evidence. If the evidence is weak or contextual, say that clearly.

## 8. Evidence Supporting Benign Classification
Formatting: bullet list only.
List all provided benign evidence. If the incident is likely malicious, still include any benign/contextual evidence if provided.

## 9. Response / Executor Outcome
Formatting: markdown table. Do NOT write this as a paragraph.
This section is REQUIRED for every report.
Include every response executor action record.
Use columns similar to:
Action | Target | Status | Executed | Dry Run | Target System | Result | Rollback
For each action, include: action_type, target_type/target_value, status, executed, dry_run, target_system, target_alias if available, result_message, executor_error if available, rollback_available, and rollback_action if available.
Do not summarize this section away. Do not omit it for report-only/no-action incidents.

## 10. Key Uncertainties and Limitations
Formatting: bullet list only.
Include missing visibility, missing logs, lack of endpoint/process context, or any uncertainty provided by the Decision Agent.

## 11. Recommended Next Steps
Formatting: numbered list.
Include practical next steps. For capabilities outside this project, label them as manual analyst recommendations.

## 12. Report Generation Note
Formatting: one short paragraph.
State that the report was generated from structured Agentic SOC pipeline outputs and that the Report Writer LLM did not change the verdict or execute actions.

MANDATORY notification structure:
Your notification_body MUST be plain text and MUST include these labels exactly:
- Alert ID:
- Node/IP:
- Verdict:
- Severity:
- Confidence:
- Action Taken:
- Recommended Next Step:

The Action Taken line MUST mention the executor outcome, including whether the action was executed or only report_requested/no_action/dry_run.
""".strip()

    user_payload = {
        "task": "Write a detailed SOC-style incident report and concise analyst notification from the provided structured evidence. Follow the mandatory structure and formatting rules exactly. Use tables and bullet lists where required, not paragraph-only writing.",
        "required_json_schema": {
            "report_title": "string",
            "report_markdown": "markdown string using the mandatory headings exactly, with tables/bullets/numbered lists as instructed",
            "notification_subject": "string",
            "notification_body": "plain text string using the mandatory notification labels exactly",
        },
        "mandatory_executor_action_summary_to_include_verbatim_or_paraphrased": action_summary,
        "current_alert": alert,
        "baseline_agent_result": baseline_finding,
        "knowledge_agent_result": knowledge_finding,
        "decision_agent_result": decision_finding,
        "response_executor_results": response_actions,
    }

    return [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False, indent=2)},
    ]

def post_json(url: str, payload: Dict[str, Any], headers: Dict[str, str], timeout: int) -> Dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url=url, data=data, headers=headers, method="POST")

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            response_text = response.read().decode("utf-8", errors="replace")
            return json.loads(response_text)
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {error.code} from {url}: {body[:1000]}") from error
    except urllib.error.URLError as error:
        raise RuntimeError(f"Could not connect to {url}: {error}") from error


def openai_compatible_chat(messages: List[Dict[str, str]], config: Dict[str, Any]) -> str:
    base_url = str(config.get("llm_base_url") or "").rstrip("/")
    api_key = str(config.get("llm_api_key") or "")
    model = str(config.get("llm_model") or "")

    if not base_url:
        raise ValueError("LLM_BASE_URL is required for openai_compatible provider.")
    if not model:
        raise ValueError("LLM_MODEL is required for openai_compatible provider.")

    if base_url.endswith("/chat/completions"):
        url = base_url
    else:
        url = f"{base_url}/chat/completions"

    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    payload = {
        "model": model,
        "messages": messages,
        "temperature": config["temperature"],
    }

    response = post_json(url, payload, headers, config["request_timeout_seconds"])

    try:
        return response["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as error:
        raise RuntimeError(f"Unexpected openai_compatible response shape: {response}") from error


def ollama_chat(messages: List[Dict[str, str]], config: Dict[str, Any]) -> str:
    base_url = str(config.get("llm_base_url") or "http://localhost:11434").rstrip("/")
    model = str(config.get("llm_model") or "llama3.1")

    url = f"{base_url}/api/chat"
    headers = {"Content-Type": "application/json"}

    payload = {
        "model": model,
        "messages": messages,
        "stream": False,
        "options": {
            "temperature": config["temperature"],
        },
    }

    response = post_json(url, payload, headers, config["request_timeout_seconds"])

    try:
        return response["message"]["content"]
    except (KeyError, TypeError) as error:
        raise RuntimeError(f"Unexpected ollama response shape: {response}") from error


def call_llm(messages: List[Dict[str, str]], config: Dict[str, Any]) -> str:
    provider = config["llm_provider"]

    if provider == "openai_compatible":
        return openai_compatible_chat(messages, config)

    if provider == "ollama":
        return ollama_chat(messages, config)

    raise ValueError(f"Unsupported LLM provider: {provider}")


def extract_json_object(text: str) -> Dict[str, Any]:
    cleaned = text.strip()

    if cleaned.startswith("```"):
        cleaned = cleaned.strip("`").strip()
        if cleaned.lower().startswith("json"):
            cleaned = cleaned[4:].strip()

    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    first = cleaned.find("{")
    last = cleaned.rfind("}")

    if first == -1 or last == -1 or last <= first:
        raise ValueError(f"No JSON object found in LLM response: {text[:500]}")

    parsed = json.loads(cleaned[first:last + 1])
    if not isinstance(parsed, dict):
        raise ValueError("LLM response JSON was not an object.")

    return parsed


def normalize_report_output(parsed: Dict[str, Any]) -> Dict[str, str]:
    return {
        "report_title": str(parsed.get("report_title") or "SOC Incident Report"),
        "report_markdown": str(parsed.get("report_markdown") or ""),
        "notification_subject": str(parsed.get("notification_subject") or "AI SOC Notification"),
        "notification_body": str(parsed.get("notification_body") or ""),
    }


# ==========================
# EMAIL SENDING
# ==========================

def send_notification_email(subject: str, body: str, config: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    if not config.get("send_email"):
        return False, "Email sending is disabled in report_llm_config.json."

    smtp_host = str(config.get("smtp_host") or "")
    smtp_port = int(config.get("smtp_port") or 587)
    smtp_username = str(config.get("smtp_username") or "")
    smtp_password = str(config.get("smtp_password") or "")
    analyst_email = str(config.get("analyst_email") or "")
    from_email = str(config.get("from_email") or smtp_username or "")

    missing = []
    if not smtp_host:
        missing.append("smtp_host")
    if not analyst_email:
        missing.append("analyst_email")
    if not from_email:
        missing.append("from_email or smtp_username")

    if missing:
        return False, f"Email not sent. Missing config: {', '.join(missing)}"

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = from_email
    message["To"] = analyst_email
    message.set_content(body)

    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=30) as server:
            if config.get("smtp_use_tls"):
                context = ssl.create_default_context()
                server.starttls(context=context)

            if smtp_username and smtp_password:
                server.login(smtp_username, smtp_password)

            server.send_message(message)

        return True, None

    except Exception as exc:
        return False, str(exc)


# ==========================
# REPORT ORCHESTRATION
# ==========================

def generate_one_report(
    decision_finding: Dict[str, Any],
    alert: Optional[Dict[str, Any]],
    baseline_finding: Optional[Dict[str, Any]],
    knowledge_finding: Optional[Dict[str, Any]],
    response_actions: List[Dict[str, Any]],
    config: Dict[str, Any],
) -> Dict[str, Any]:
    started_at = now_utc()
    alert_id = decision_finding.get("input_alert_id") or decision_finding.get("alert_id") or "unknown"
    node = decision_finding.get("node") or decision_finding.get("decision", {}).get("node") or "unknown"

    reduced_alert = reduce_alert_for_report(alert)
    reduced_baseline = reduce_agent_finding(baseline_finding)
    reduced_knowledge = reduce_agent_finding(knowledge_finding)
    reduced_decision = reduce_agent_finding(decision_finding) or decision_finding
    reduced_actions = [reduce_response_action(action) for action in response_actions]

    provider = config["llm_provider"]
    model = config.get("llm_model") or "mock"

    fallback_report = build_template_report(alert, baseline_finding, knowledge_finding, decision_finding, response_actions)
    fallback_subject, fallback_body = build_template_notification(
        decision_finding,
        response_actions,
        subject_prefix=str(config.get("email_subject_prefix") or "[AI SOC]"),
    )

    llm_error = None
    report_source = "template_fallback"

    if provider == "mock":
        report_output = {
            "report_title": "SOC Incident Report",
            "report_markdown": fallback_report,
            "notification_subject": fallback_subject,
            "notification_body": fallback_body,
        }
        report_source = "template_mock"
    else:
        messages = build_messages(
            reduced_alert,
            reduced_baseline,
            reduced_knowledge,
            reduced_decision,
            reduced_actions,
        )
        try:
            llm_text = call_llm(messages, config)
            parsed = extract_json_object(llm_text)
            report_output = normalize_report_output(parsed)

            if not report_output["report_markdown"].strip():
                raise ValueError("LLM returned an empty report_markdown field.")
            if not report_output["notification_body"].strip():
                report_output["notification_body"] = fallback_body
            if not report_output["notification_subject"].strip():
                report_output["notification_subject"] = fallback_subject

            report_source = provider
        except Exception as exc:
            llm_error = str(exc)
            if config.get("fallback_to_template_on_error", True):
                report_output = {
                    "report_title": "SOC Incident Report",
                    "report_markdown": fallback_report,
                    "notification_subject": fallback_subject,
                    "notification_body": fallback_body,
                }
                report_source = "template_fallback_after_llm_error"
            else:
                raise

    filename_base = safe_filename(str(alert_id))
    report_path = Path(config["reports_dir"]) / f"incident_{filename_base}.md"
    notification_path = Path(config["notifications_dir"]) / f"notification_{filename_base}.txt"

    write_text(report_path, report_output["report_markdown"])
    write_text(notification_path, report_output["notification_body"])

    should_email = notification_required(decision_finding, response_actions)
    email_sent = False
    email_error = None

    if should_email:
        email_sent, email_error = send_notification_email(
            report_output["notification_subject"],
            report_output["notification_body"],
            config,
        )

    return {
        "type": "report_llm_finding",
        "created_at": now_utc(),
        "started_at": started_at,
        "input_alert_id": alert_id,
        "node": node,
        "llm_provider": provider,
        "llm_model": model,
        "report_source": report_source,
        "llm_error": llm_error,
        "report_title": report_output["report_title"],
        "report_path": str(report_path),
        "notification_path": str(notification_path),
        "notification_required": should_email,
        "email_send_enabled": bool(config.get("send_email")),
        "email_sent": email_sent,
        "email_error": email_error,
        "response_action_count": len(response_actions),
    }


def main() -> None:
    config = load_config()

    print("[+] Starting Report LLM Agent")
    print(f"[+] Project folder: {PROJECT_DIR}")
    print("[+] Reading incident context from SQLite")
    print(f"[+] Compatibility JSONL export: {OUTPUT_FILE}")
    print(f"[+] Reports folder: {config['reports_dir']}")
    print(f"[+] Notifications folder: {config['notifications_dir']}")
    print(f"[+] LLM provider: {config['llm_provider']}")
    print(f"[+] LLM model: {config.get('llm_model') or 'mock'}")
    print(f"[+] Email sending enabled: {config['send_email']}")
    print(f"[+] Force regenerate reports: {config['force_regenerate_reports']}")
    print()

    init_db()
    connection = connect_db()
    report_inputs, alerts_read, skipped_existing = load_report_inputs(
        connection,
        config["max_reports_to_generate"],
        config["force_regenerate_reports"],
    )

    inserted_results = []
    skipped_missing_decision = 0
    reports_generated = 0
    notifications_generated = 0
    emails_attempted = 0
    emails_sent = 0
    emails_skipped = 0

    for index, report_input in enumerate(report_inputs, start=1):
        alert_id = report_input["alert_id"]
        decision_finding = report_input["decision_finding"]
        if decision_finding is None:
            print(f"[!] Skipping report for {alert_id}: decision finding is missing")
            skipped_missing_decision += 1
            continue

        node = decision_finding.get("node")
        response_actions = load_response_actions(connection, alert_id)

        print(f"[+] Writing report {index}/{len(report_inputs)}: {alert_id} | node={node}")

        result = generate_one_report(
            decision_finding=decision_finding,
            alert=report_input["alert"],
            baseline_finding=report_input["baseline_finding"],
            knowledge_finding=report_input["knowledge_finding"],
            response_actions=response_actions,
            config=config,
        )
        reports_generated += 1
        notifications_generated += int(bool(result.get("notification_path")))
        email_attempted = bool(
            result.get("notification_required") and result.get("email_send_enabled")
        )
        emails_attempted += int(email_attempted)
        emails_sent += int(bool(result.get("email_sent")))
        emails_skipped += int(not email_attempted)

        with connection:
            cursor = connection.execute(
                """
                INSERT INTO reports (
                    alert_id, report_path, notification_path,
                    report_json, created_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(alert_id) DO UPDATE SET
                    report_path = excluded.report_path,
                    notification_path = excluded.notification_path,
                    report_json = excluded.report_json,
                    created_at = excluded.created_at
                """,
                (
                    alert_id,
                    result.get("report_path"),
                    result.get("notification_path"),
                    json_dumps(result),
                    result.get("created_at") or utc_now_iso(),
                ),
            )
        if cursor.rowcount == 1:
            inserted_results.append(result)

        if config["llm_provider"] != "mock":
            time.sleep(0.2)

    export_written = False
    if inserted_results:
        if config["overwrite_output_file"]:
            export_records = load_all_database_reports(connection)
        else:
            export_records = inserted_results
        write_jsonl(
            OUTPUT_FILE,
            export_records,
            overwrite=config["overwrite_output_file"],
        )
        export_written = True

    connection.close()

    print()
    print("[+] Report generation finished")
    print(f"[+] Alerts read: {alerts_read}")
    print(f"[+] Reports skipped because already exist: {skipped_existing}")
    print(f"[+] Reports skipped because decision is missing: {skipped_missing_decision}")
    print(f"[+] Reports generated: {reports_generated}")
    print(f"[+] Notifications generated: {notifications_generated}")
    print(f"[+] Emails attempted: {emails_attempted}")
    print(f"[+] Emails sent: {emails_sent}")
    print(f"[+] Emails skipped: {emails_skipped}")
    print(f"[+] Rows inserted into SQLite: {len(inserted_results)}")
    if export_written:
        print(f"[+] JSONL export written to: {OUTPUT_FILE}")
    else:
        print("[+] No new JSONL export records were needed")


if __name__ == "__main__":
    main()
