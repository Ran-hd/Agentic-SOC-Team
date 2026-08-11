"""
baseline_llm_agent.py

Baseline Analysis Agent for an Agentic SOC project.

What it does:
- Reads detector alerts and per-device baselines from SQLite
- For each alert, sends ONLY that alert + that device's baseline to an LLM
- Saves structured baseline analysis to SQLite
- Keeps baseline_llm_findings.jsonl as a compatibility export

Supported LLM modes:
1. mock
   - No API key needed.
   - Uses simple rule-based comparison so you can test the pipeline.

2. openai_compatible
   - Works with APIs that expose a /v1/chat/completions style endpoint.
   - Can also work with local servers that provide the same interface.

3. ollama
   - Works with a local Ollama server using /api/chat.

Configuration can be done using environment variables or llm_config.json.
Environment variables override llm_config.json.

Example environment configuration for an OpenAI-compatible API:
    set LLM_PROVIDER=openai_compatible
    set LLM_BASE_URL=https://your-provider.example/v1
    set LLM_API_KEY=your_api_key_here
    set LLM_MODEL=your-model-name
    python baseline_llm_agent.py

Example for Ollama:
    set LLM_PROVIDER=ollama
    set LLM_BASE_URL=http://localhost:11434
    set LLM_MODEL=llama3.1
    python baseline_llm_agent.py

Linux/macOS use export instead of set.
"""

import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from soc_db import connect_db, init_db, json_dumps, json_loads, utc_now_iso


# ==========================
# PATH CONFIGURATION
# ==========================

PROJECT_DIR = Path(__file__).resolve().parent

OUTPUT_FILE = PROJECT_DIR / "baseline_llm_findings.jsonl"
CONFIG_FILE = PROJECT_DIR / "llm_config.json"


# ==========================
# DEFAULT CONFIGURATION
# ==========================

DEFAULT_CONFIG = {
    # mock = no external LLM, useful for testing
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

    "temperature": 0.1,
    "request_timeout_seconds": 90,
    "max_alerts_to_analyze": 50,
    "overwrite_output_file": True,

    # If the LLM call fails, write a mock/rule-based analysis instead of stopping.
    "fallback_to_mock_on_error": True,
}


# ==========================
# BASIC HELPERS
# ==========================

def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def read_json_file(path: Path) -> Dict[str, Any]:
    if not path.exists():
        print(f"[!] File not found: {path}")
        return {}

    with path.open("r", encoding="utf-8", errors="replace") as file:
        return json.load(file)


def write_jsonl(path: Path, records: Iterable[Dict[str, Any]], overwrite: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = "w" if overwrite else "a"

    with path.open(mode, encoding="utf-8") as file:
        for record in records:
            file.write(json.dumps(record, ensure_ascii=False) + "\n")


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


def load_config() -> Dict[str, Any]:
    file_config = {}

    if CONFIG_FILE.exists():
        try:
            file_config = read_json_file(CONFIG_FILE)
        except json.JSONDecodeError:
            print(f"[!] Could not parse {CONFIG_FILE}. Using defaults/env only.")

    merged = dict(DEFAULT_CONFIG)
    merged.update(file_config)

    final_config = {
        "llm_provider": env_or_config(merged, "LLM_PROVIDER", "llm_provider", DEFAULT_CONFIG["llm_provider"]).lower(),
        "llm_base_url": env_or_config(merged, "LLM_BASE_URL", "llm_base_url", DEFAULT_CONFIG["llm_base_url"]),
        "llm_api_key": env_or_config(merged, "LLM_API_KEY", "llm_api_key", DEFAULT_CONFIG["llm_api_key"]),
        "llm_model": env_or_config(merged, "LLM_MODEL", "llm_model", DEFAULT_CONFIG["llm_model"]),
        "temperature": env_float_or_config(merged, "LLM_TEMPERATURE", "temperature", DEFAULT_CONFIG["temperature"]),
        "request_timeout_seconds": env_int_or_config(merged, "LLM_TIMEOUT_SECONDS", "request_timeout_seconds", DEFAULT_CONFIG["request_timeout_seconds"]),
        "max_alerts_to_analyze": env_int_or_config(merged, "MAX_ALERTS_TO_ANALYZE", "max_alerts_to_analyze", DEFAULT_CONFIG["max_alerts_to_analyze"]),
        "overwrite_output_file": env_bool_or_config(merged, "OVERWRITE_BASELINE_LLM_OUTPUT", "overwrite_output_file", DEFAULT_CONFIG["overwrite_output_file"]),
        "fallback_to_mock_on_error": env_bool_or_config(merged, "FALLBACK_TO_MOCK_ON_ERROR", "fallback_to_mock_on_error", DEFAULT_CONFIG["fallback_to_mock_on_error"]),
    }

    if final_config["llm_provider"] == "ollama":
        final_config["llm_base_url"] = final_config["llm_base_url"] or "http://localhost:11434"
        final_config["llm_model"] = final_config["llm_model"] or "llama3.1"

    return final_config


# ==========================
# SQLITE INPUT LOADING
# ==========================

def load_pending_alerts(
    connection: Any,
    limit: int,
) -> Tuple[List[Dict[str, Any]], int, int]:
    rows = connection.execute(
        """
        SELECT alerts.alert_json, baseline_findings.alert_id AS existing_finding_id
        FROM alerts
        LEFT JOIN baseline_findings
          ON baseline_findings.alert_id = alerts.alert_id
        ORDER BY alerts.created_at, alerts.alert_id
        """
    ).fetchall()

    pending_alerts = []
    skipped_existing = 0
    for row in rows:
        if row["existing_finding_id"] is not None:
            skipped_existing += 1
            continue

        alert = json_loads(row["alert_json"])
        if not isinstance(alert, dict):
            print("[!] Skipped alert with invalid alert_json in SQLite")
            continue

        if alert.get("is_alert") is False:
            continue

        if limit <= 0 or len(pending_alerts) < limit:
            pending_alerts.append(alert)

    return pending_alerts, len(rows), skipped_existing


def load_device_baseline(connection: Any, node: Any) -> Optional[Dict[str, Any]]:
    if not node:
        return None

    row = connection.execute(
        "SELECT baseline_json FROM device_baselines WHERE node = ?",
        (str(node),),
    ).fetchone()
    if row is None:
        return None

    baseline = json_loads(row["baseline_json"])
    if not isinstance(baseline, dict):
        print(f"[!] Invalid baseline_json in SQLite for node {node}")
        return None
    return baseline


def load_all_database_findings(connection: Any) -> List[Dict[str, Any]]:
    findings = []
    rows = connection.execute(
        "SELECT finding_json FROM baseline_findings ORDER BY id"
    ).fetchall()
    for row in rows:
        finding = json_loads(row["finding_json"])
        if isinstance(finding, dict):
            findings.append(finding)
    return findings


# ==========================
# DATA REDUCTION FOR LLM
# ==========================

def keep_first(items: Any, limit: int = 20) -> Any:
    if isinstance(items, list):
        return items[:limit]
    return items


def reduce_trigger(trigger: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": trigger.get("id"),
        "category": trigger.get("category"),
        "description": trigger.get("description"),
        "observed_value": trigger.get("observed_value"),
        "threshold_value": trigger.get("threshold_value"),
        "priority_points": trigger.get("priority_points"),
        "evidence": trigger.get("evidence", {}),
    }


def reduce_edge(edge: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "source": edge.get("source"),
        "target": edge.get("target"),
        "weight": edge.get("weight"),
        "ports": keep_first(edge.get("ports", []), 20),
        "protocols": keep_first(edge.get("protocols", []), 20),
        "services": keep_first(edge.get("services", []), 20),
        "bytes_sent": edge.get("bytes_sent", 0),
        "bytes_received": edge.get("bytes_received", 0),
        "dns_queries": edge.get("dns_queries", 0),
        "failed_dns_queries": edge.get("failed_dns_queries", 0),
        "domains": keep_first(edge.get("domains", []), 20),
        "http_requests": edge.get("http_requests", 0),
        "http_hosts": keep_first(edge.get("http_hosts", []), 20),
    }


def reduce_alert_for_llm(alert: Dict[str, Any]) -> Dict[str, Any]:
    edge_context = alert.get("edge_context", {})

    return {
        "alert_id": alert.get("alert_id"),
        "detector_type": alert.get("detector_type"),
        "node": alert.get("node"),
        "window": alert.get("window"),
        "priority_score": alert.get("priority_score"),
        "min_priority_score_to_alert": alert.get("min_priority_score_to_alert"),
        "is_infrastructure_node": alert.get("is_infrastructure_node"),
        "triggers": [reduce_trigger(trigger) for trigger in alert.get("triggers", [])],
        "graph_metrics": alert.get("graph_metrics", {}),
        "behavior_features": alert.get("behavior_features", {}),
        "node_context": {
            "ports": keep_first(alert.get("node_context", {}).get("ports", []), 30),
            "protocols": keep_first(alert.get("node_context", {}).get("protocols", []), 30),
            "domains": keep_first(alert.get("node_context", {}).get("domains", []), 30),
            "http_hosts": keep_first(alert.get("node_context", {}).get("http_hosts", []), 30),
            "http_methods": keep_first(alert.get("node_context", {}).get("http_methods", []), 30),
            "user_agents": keep_first(alert.get("node_context", {}).get("user_agents", []), 10),
            "log_types": keep_first(alert.get("node_context", {}).get("log_types", []), 20),
        },
        "neighbors": {
            "outgoing_destinations": keep_first(alert.get("neighbors", {}).get("outgoing_destinations", []), 30),
            "incoming_sources": keep_first(alert.get("neighbors", {}).get("incoming_sources", []), 30),
        },
        "edge_context": {
            "top_outgoing_edges": [reduce_edge(edge) for edge in edge_context.get("top_outgoing_edges", [])[:5]],
            "top_incoming_edges": [reduce_edge(edge) for edge in edge_context.get("top_incoming_edges", [])[:5]],
            "suspicious_outgoing_edges": [reduce_edge(edge) for edge in edge_context.get("suspicious_outgoing_edges", [])[:5]],
            "suspicious_incoming_edges": [reduce_edge(edge) for edge in edge_context.get("suspicious_incoming_edges", [])[:5]],
        },
    }


def reduce_baseline_for_llm(baseline: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not baseline:
        return None

    return {
        "ip": baseline.get("ip"),
        "baseline_status": baseline.get("baseline_status"),
        "baseline_confidence": baseline.get("baseline_confidence"),
        "clean_windows_observed": baseline.get("clean_windows_observed"),
        "min_clean_windows_usable": baseline.get("min_clean_windows_usable"),
        "min_clean_windows_mature": baseline.get("min_clean_windows_mature"),
        "first_seen": baseline.get("first_seen"),
        "last_seen": baseline.get("last_seen"),
        "normal_activity_summary": baseline.get("normal_activity_summary", {}),
        "per_window_statistics": baseline.get("per_window_statistics", {}),
        "baseline_usage_note": baseline.get("baseline_usage_note"),
    }


# ==========================
# PROMPT BUILDING
# ==========================

def build_messages(alert: Dict[str, Any], baseline: Optional[Dict[str, Any]]) -> List[Dict[str, str]]:
    system_prompt = """
You are the Baseline Analysis Agent in an Agentic SOC system.

Your job is NOT to decide whether the activity is malicious in general.
Your job is to compare the current detector alert against the normal baseline of the same device/IP.

Rules:
- Use only the provided alert and baseline data.
- Do not invent baseline values.
- If the baseline is missing, say baseline comparison is unavailable.
- If baseline_status is learning, do not make a strong conclusion.
- If baseline_status is usable_limited, compare carefully and use medium confidence.
- If baseline_status is mature, compare normally and use higher confidence when the comparison is clear.
- Focus on whether the current behavior is unusual for this specific device.
- Do not call something malicious only because it is higher than baseline.
- Separate unusual aspects from normal aspects.
- Return true and false as real JSON booleans, not strings.
- Return only valid JSON. No markdown. No explanation outside JSON.
""".strip()

    user_payload = {
        "task": "Compare this detector alert against this node's normal baseline.",
        "required_json_schema": {
            "agent": "baseline_llm",
            "node": "string",
            "alert_id": "string",
            "baseline_status": "missing | learning | usable_limited | mature | unknown",
            "baseline_confidence": "none | low | medium | high",
            "is_behavior_unusual_for_this_device": "boolean true | boolean false | string unknown",
            "unusual_aspects": ["string"],
            "normal_aspects": ["string"],
            "missing_baseline_information": ["string"],
            "baseline_based_assessment": "string",
            "recommended_next_step": "string",
        },
        "current_alert": alert,
        "device_baseline": baseline,
    }

    return [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False, indent=2)},
    ]


# ==========================
# LLM CLIENTS
# ==========================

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


# ==========================
# JSON PARSING / VALIDATION
# ==========================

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


def normalize_boolean_like(value: Any) -> Any:
    if isinstance(value, bool):
        return value

    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized == "true":
            return True
        if normalized == "false":
            return False

    return "unknown"


def normalize_analysis(analysis: Dict[str, Any], alert: Dict[str, Any], baseline: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    node = alert.get("node")
    alert_id = alert.get("alert_id")
    baseline_status = "missing" if baseline is None else baseline.get("baseline_status", "unknown")

    defaults = {
        "agent": "baseline_llm",
        "node": node,
        "alert_id": alert_id,
        "baseline_status": baseline_status,
        "baseline_confidence": "none" if baseline is None else baseline.get("baseline_confidence", "unknown"),
        "is_behavior_unusual_for_this_device": "unknown",
        "unusual_aspects": [],
        "normal_aspects": [],
        "missing_baseline_information": [],
        "baseline_based_assessment": "",
        "recommended_next_step": "Send to the final decision agent with the knowledge-agent analysis.",
    }

    normalized = dict(defaults)
    normalized.update(analysis)

    # Force stable identity fields so bad model output cannot change them.
    normalized["agent"] = "baseline_llm"
    normalized["node"] = node
    normalized["alert_id"] = alert_id
    normalized["baseline_status"] = baseline_status
    normalized["is_behavior_unusual_for_this_device"] = normalize_boolean_like(
        normalized.get("is_behavior_unusual_for_this_device")
    )

    for key in ["unusual_aspects", "normal_aspects", "missing_baseline_information"]:
        if not isinstance(normalized.get(key), list):
            normalized[key] = [str(normalized[key])]

    return normalized


# ==========================
# MOCK / RULE-BASED FALLBACK
# ==========================

def stat_value(baseline: Dict[str, Any], stat_name: str, field: str) -> Optional[float]:
    try:
        value = baseline.get("per_window_statistics", {}).get(stat_name, {}).get(field)
        if value is None:
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def compare_metric(
    unusual: List[str],
    normal: List[str],
    metric_label: str,
    alert_value: Any,
    baseline_stat_name: str,
    baseline: Dict[str, Any],
) -> None:
    try:
        alert_number = float(alert_value or 0)
    except (TypeError, ValueError):
        return

    avg_value = stat_value(baseline, baseline_stat_name, "avg")
    p95_value = stat_value(baseline, baseline_stat_name, "p95")
    max_value = stat_value(baseline, baseline_stat_name, "max")

    if avg_value is None and p95_value is None and max_value is None:
        return

    if p95_value is not None and alert_number > p95_value:
        unusual.append(
            f"{metric_label} is above this device's p95 baseline "
            f"(alert={alert_number:g}, p95={p95_value:g})."
        )
    elif max_value is not None and alert_number <= max_value:
        normal.append(
            f"{metric_label} is within the device's previously observed baseline range "
            f"(alert={alert_number:g}, max={max_value:g})."
        )
    elif avg_value is not None:
        normal.append(
            f"{metric_label} is not clearly abnormal compared with the available baseline "
            f"(alert={alert_number:g}, avg={avg_value:g})."
        )


def mock_baseline_analysis(alert: Dict[str, Any], baseline: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    node = alert.get("node")
    alert_id = alert.get("alert_id")

    if not baseline:
        return {
            "agent": "baseline_llm",
            "node": node,
            "alert_id": alert_id,
            "baseline_status": "missing",
            "baseline_confidence": "none",
            "is_behavior_unusual_for_this_device": "unknown",
            "unusual_aspects": [],
            "normal_aspects": [],
            "missing_baseline_information": ["No baseline exists for this node."],
            "baseline_based_assessment": "Baseline comparison is unavailable because this device has no baseline yet.",
            "recommended_next_step": "Send the alert to the knowledge agent and collect more clean data for this device.",
        }

    status = baseline.get("baseline_status", "unknown")
    confidence = baseline.get("baseline_confidence", "unknown")
    clean_windows = baseline.get("clean_windows_observed", 0)
    features = alert.get("behavior_features", {})
    graph_metrics = alert.get("graph_metrics", {})

    unusual: List[str] = []
    normal: List[str] = []
    missing: List[str] = []

    compare_metric(unusual, normal, "Total outgoing events", graph_metrics.get("weighted_out_degree"), "outgoing_events_per_window", baseline)
    compare_metric(unusual, normal, "Total connections", features.get("total_connections"), "outgoing_connections_per_window", baseline)
    compare_metric(unusual, normal, "Unique destination IPs", features.get("unique_destination_ips"), "unique_destinations_per_window", baseline)
    compare_metric(unusual, normal, "Unique destination ports", features.get("unique_ports"), "unique_destination_ports_per_window", baseline)
    compare_metric(unusual, normal, "DNS queries", features.get("dns_queries"), "dns_queries_per_window", baseline)
    compare_metric(unusual, normal, "Unique DNS domains", features.get("unique_domains"), "unique_domains_per_window", baseline)
    compare_metric(unusual, normal, "Failed DNS queries", features.get("failed_dns_queries"), "failed_dns_queries_per_window", baseline)
    compare_metric(unusual, normal, "HTTP requests", features.get("http_requests"), "http_requests_per_window", baseline)
    compare_metric(unusual, normal, "Unique HTTP hosts", features.get("unique_http_hosts"), "unique_http_hosts_per_window", baseline)
    compare_metric(unusual, normal, "Bytes sent", features.get("total_bytes_sent"), "bytes_sent_per_window", baseline)
    compare_metric(unusual, normal, "Bytes received", features.get("total_bytes_received"), "bytes_received_per_window", baseline)

    if status == "learning":
        baseline_confidence = "low"
        unusual_decision: Any = "unknown" if unusual else False
        assessment = (
            f"This device baseline is still learning ({clean_windows} clean windows), "
            "so the comparison should not be treated as strong evidence. "
        )
    elif status == "usable_limited":
        baseline_confidence = "medium"
        unusual_decision = bool(unusual)
        assessment = "The baseline is usable but limited, so the comparison has medium confidence. "
    elif status == "mature":
        baseline_confidence = "high"
        unusual_decision = bool(unusual)
        assessment = "The baseline is mature, so deviations from it are more meaningful. "
    else:
        baseline_confidence = confidence or "unknown"
        unusual_decision = bool(unusual) if unusual else "unknown"
        assessment = "Baseline maturity is unknown, so confidence is limited. "

    if unusual:
        assessment += "The alert contains behavior that is unusual for this device."
    else:
        assessment += "The alert is not clearly unusual compared with the available baseline."

    if not baseline.get("per_window_statistics"):
        missing.append("per_window_statistics missing from baseline.")

    return {
        "agent": "baseline_llm",
        "node": node,
        "alert_id": alert_id,
        "baseline_status": status,
        "baseline_confidence": baseline_confidence,
        "is_behavior_unusual_for_this_device": unusual_decision,
        "unusual_aspects": unusual,
        "normal_aspects": normal[:10],
        "missing_baseline_information": missing,
        "baseline_based_assessment": assessment,
        "recommended_next_step": "Send this baseline comparison to the final decision agent together with the knowledge-agent analysis.",
    }


# ==========================
# ANALYSIS ORCHESTRATION
# ==========================

def call_llm(messages: List[Dict[str, str]], config: Dict[str, Any]) -> str:
    provider = config["llm_provider"]

    if provider == "openai_compatible":
        return openai_compatible_chat(messages, config)

    if provider == "ollama":
        return ollama_chat(messages, config)

    raise ValueError(f"Unsupported LLM provider: {provider}")


def analyze_one_alert(alert: Dict[str, Any], baseline: Optional[Dict[str, Any]], config: Dict[str, Any]) -> Dict[str, Any]:
    reduced_alert = reduce_alert_for_llm(alert)
    reduced_baseline = reduce_baseline_for_llm(baseline)

    started_at = now_utc()
    provider = config["llm_provider"]
    model = config.get("llm_model") or "mock"

    if provider == "mock":
        analysis = mock_baseline_analysis(reduced_alert, reduced_baseline)
        source = "mock_rule_based"
        error = None
    else:
        messages = build_messages(reduced_alert, reduced_baseline)
        try:
            llm_text = call_llm(messages, config)
            parsed = extract_json_object(llm_text)
            analysis = normalize_analysis(parsed, reduced_alert, reduced_baseline)
            source = provider
            error = None
        except Exception as exc:  # Keep pipeline alive and store what went wrong.
            error = str(exc)
            if config.get("fallback_to_mock_on_error", True):
                analysis = mock_baseline_analysis(reduced_alert, reduced_baseline)
                source = "mock_rule_based_after_llm_error"
            else:
                analysis = {
                    "agent": "baseline_llm",
                    "node": reduced_alert.get("node"),
                    "alert_id": reduced_alert.get("alert_id"),
                    "baseline_status": "missing" if reduced_baseline is None else reduced_baseline.get("baseline_status", "unknown"),
                    "baseline_confidence": "none",
                    "is_behavior_unusual_for_this_device": "unknown",
                    "unusual_aspects": [],
                    "normal_aspects": [],
                    "missing_baseline_information": [],
                    "baseline_based_assessment": "LLM analysis failed and fallback was disabled.",
                    "recommended_next_step": "Fix LLM configuration and rerun baseline_llm_agent.py.",
                }
                source = "llm_error_no_fallback"

    return {
        "type": "baseline_llm_finding",
        "created_at": now_utc(),
        "started_at": started_at,
        "input_alert_id": reduced_alert.get("alert_id"),
        "node": reduced_alert.get("node"),
        "llm_provider": provider,
        "llm_model": model,
        "analysis_source": source,
        "llm_error": error,
        "baseline_available": reduced_baseline is not None,
        "baseline_status": None if reduced_baseline is None else reduced_baseline.get("baseline_status"),
        "analysis": analysis,
    }


def main() -> None:
    config = load_config()

    print("[+] Starting Baseline LLM Agent")
    print(f"[+] Project folder: {PROJECT_DIR}")
    print("[+] Reading alerts and device baselines from SQLite")
    print(f"[+] Compatibility JSONL export: {OUTPUT_FILE}")
    print(f"[+] LLM provider: {config['llm_provider']}")
    print(f"[+] LLM model: {config.get('llm_model') or 'mock'}")
    print()

    init_db()
    connection = connect_db()
    alerts, alerts_read, skipped_existing = load_pending_alerts(
        connection,
        config["max_alerts_to_analyze"],
    )

    inserted_results = []
    alerts_analyzed = 0

    for index, alert in enumerate(alerts, start=1):
        node = alert.get("node")
        alert_id = alert.get("alert_id")
        baseline = load_device_baseline(connection, node)

        print(f"[+] Analyzing alert {index}/{len(alerts)}: {alert_id} | node={node}")

        result = analyze_one_alert(alert, baseline, config)
        alerts_analyzed += 1
        with connection:
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO baseline_findings (
                    alert_id, node, finding_json, created_at
                ) VALUES (?, ?, ?, ?)
                """,
                (
                    alert_id,
                    node,
                    json_dumps(result),
                    result.get("created_at") or utc_now_iso(),
                ),
            )
        if cursor.rowcount == 1:
            inserted_results.append(result)

        # Small delay to be gentle with remote APIs.
        if config["llm_provider"] != "mock":
            time.sleep(0.2)

    export_written = False
    if inserted_results:
        if config["overwrite_output_file"]:
            export_records = load_all_database_findings(connection)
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
    print("[+] Baseline LLM analysis finished")
    print(f"[+] Alerts read: {alerts_read}")
    print(f"[+] Alerts skipped because finding already exists: {skipped_existing}")
    print(f"[+] Alerts analyzed: {alerts_analyzed}")
    print(f"[+] Findings inserted into SQLite: {len(inserted_results)}")
    if export_written:
        print(f"[+] JSONL export written to: {OUTPUT_FILE}")
    else:
        print("[+] No new JSONL export records were needed")


if __name__ == "__main__":
    main()
