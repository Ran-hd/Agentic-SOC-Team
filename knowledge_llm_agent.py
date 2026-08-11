"""
knowledge_llm_agent.py

Knowledge Analysis Agent for an Agentic SOC project.

What it does:
- Reads detector alerts and related alert history from SQLite
- Sends each alert + small related history context to an LLM
- Saves structured knowledge-based analysis to SQLite
- Keeps knowledge_llm_findings.jsonl as a compatibility export

Important:
- This agent does NOT use device_baselines.json.
- This agent does NOT decide the final verdict alone.
- Its job is to explain the alert using general cybersecurity knowledge.
- The final decision agent should later combine this result with baseline analysis.

Supported LLM modes:
1. mock
   - No API key needed.
   - Uses simple rule-based knowledge analysis so you can test the pipeline.

2. openai_compatible
   - Works with APIs that expose a /chat/completions endpoint.
   - Example Gemini base URL: https://generativelanguage.googleapis.com/v1beta/openai/
   - Example model: gemini-3.1-flash-lite

3. ollama
   - Works with a local Ollama server using /api/chat.

Configuration:
- Uses llm_config.json if present.
- Environment variables override llm_config.json.
- Do NOT hard-code real API keys in this file.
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

OUTPUT_FILE = PROJECT_DIR / "knowledge_llm_findings.jsonl"
CONFIG_FILE = PROJECT_DIR / "llm_config.json"


# ==========================
# DEFAULT CONFIGURATION
# ==========================

DEFAULT_CONFIG = {
    # mock = no external LLM, useful for testing
    # openai_compatible = POST to /chat/completions
    # ollama = POST to /api/chat
    "llm_provider": "mock",

    # For openai_compatible: cloud API base URL or local server base URL.
    # For ollama: usually http://localhost:11434
    "llm_base_url": "",

    # Do not hard-code real API keys here. Use environment variables or llm_config.json.
    "llm_api_key": "",

    # Set this to the model name used by your provider/local server.
    "llm_model": "",

    "temperature": 0.1,
    "request_timeout_seconds": 90,
    "max_alerts_to_analyze": 50,
    "overwrite_output_file": True,

    # If the LLM call fails, write a mock/rule-based analysis instead of stopping.
    "fallback_to_mock_on_error": True,

    # How many related recent alerts to include as context for the same node.
    "related_history_limit": 5,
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
        "overwrite_output_file": env_bool_or_config(merged, "OVERWRITE_KNOWLEDGE_LLM_OUTPUT", "overwrite_output_file", DEFAULT_CONFIG["overwrite_output_file"]),
        "fallback_to_mock_on_error": env_bool_or_config(merged, "FALLBACK_TO_MOCK_ON_ERROR", "fallback_to_mock_on_error", DEFAULT_CONFIG["fallback_to_mock_on_error"]),
        "related_history_limit": env_int_or_config(merged, "RELATED_HISTORY_LIMIT", "related_history_limit", DEFAULT_CONFIG["related_history_limit"]),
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
        SELECT
            alerts.alert_json,
            alerts.created_at,
            knowledge_findings.alert_id AS existing_finding_id
        FROM alerts
        LEFT JOIN knowledge_findings
          ON knowledge_findings.alert_id = alerts.alert_id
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
            alert["_database_created_at"] = row["created_at"]
            pending_alerts.append(alert)

    return pending_alerts, len(rows), skipped_existing


def load_database_alert_history(connection: Any) -> List[Dict[str, Any]]:
    history = []
    rows = connection.execute(
        "SELECT alert_json, created_at FROM alerts ORDER BY created_at, alert_id"
    ).fetchall()
    for row in rows:
        alert = json_loads(row["alert_json"])
        if not isinstance(alert, dict):
            continue

        window = alert.get("window", {})
        triggers = alert.get("triggers", [])
        history.append({
            "alert_id": alert.get("alert_id"),
            "node": alert.get("node"),
            "window_id": window.get("window_id"),
            "window_start": window.get("window_start"),
            "window_end": window.get("window_end"),
            "window_end_ts": window.get("window_end_ts"),
            "created_at": row["created_at"],
            "priority_score": alert.get("priority_score"),
            "trigger_ids": [trigger.get("id") for trigger in triggers if trigger.get("id")],
            "trigger_categories": sorted({
                trigger.get("category") for trigger in triggers if trigger.get("category")
            }),
            "graph_metrics": alert.get("graph_metrics", {}),
            "behavior_features": alert.get("behavior_features", {}),
        })
    return history


def load_all_database_findings(connection: Any) -> List[Dict[str, Any]]:
    findings = []
    rows = connection.execute(
        "SELECT finding_json FROM knowledge_findings ORDER BY id"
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
        "edge_triggers": [reduce_trigger(trigger) for trigger in edge.get("edge_triggers", [])],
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
        "decision_logic": alert.get("decision_logic"),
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


def related_history_for_alert(alert: Dict[str, Any], history: List[Dict[str, Any]], limit: int) -> List[Dict[str, Any]]:
    if limit <= 0:
        return []

    node = alert.get("node")
    alert_id = alert.get("alert_id")
    window_end_ts = alert.get("window", {}).get("window_end_ts")
    created_at = alert.get("_database_created_at")
    trigger_ids = {
        trigger.get("id") for trigger in alert.get("triggers", []) if trigger.get("id")
    }
    trigger_categories = {
        trigger.get("category")
        for trigger in alert.get("triggers", [])
        if trigger.get("category")
    }

    related = []
    for record in history:
        if record.get("alert_id") == alert_id:
            continue

        same_node = bool(node) and record.get("node") == node
        similar_triggers = bool(
            trigger_ids.intersection(record.get("trigger_ids", []))
            or trigger_categories.intersection(record.get("trigger_categories", []))
        )
        if not same_node and not similar_triggers:
            continue

        # Related context must precede the current alert by event time or insertion time.
        record_ts = record.get("window_end_ts")
        is_earlier = False
        if window_end_ts is not None and record_ts is not None:
            try:
                is_earlier = float(record_ts) < float(window_end_ts)
            except (TypeError, ValueError):
                pass
        if created_at and record.get("created_at"):
            is_earlier = is_earlier or str(record["created_at"]) < str(created_at)
        if not is_earlier:
            continue

        related.append({
            "alert_id": record.get("alert_id"),
            "node": record.get("node"),
            "window_id": record.get("window_id"),
            "window_start": record.get("window_start"),
            "window_end": record.get("window_end"),
            "priority_score": record.get("priority_score"),
            "trigger_ids": record.get("trigger_ids", []),
            "trigger_categories": record.get("trigger_categories", []),
            "graph_metrics": record.get("graph_metrics", {}),
            "behavior_features": record.get("behavior_features", {}),
        })

    related.sort(key=lambda item: item.get("window_end", ""))
    return related[-limit:]


# ==========================
# PROMPT BUILDING
# ==========================


def build_messages(alert: Dict[str, Any], related_history: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    system_prompt = """
You are the Knowledge Analysis Agent in an Agentic SOC system.

Your job is NOT to compare the alert against a device baseline.
Your job is NOT to make the final decision alone.
Your job is to analyze the current detector alert using general cybersecurity knowledge.

Rules:
- Use only the provided alert and related alert history.
- Do not invent evidence that is not present.
- Explain what known attack patterns could match the behavior, if any.
- Also mention benign explanations when the evidence is weak or common in normal networks.
- Do not say something is malicious with certainty unless the provided evidence clearly supports it.
- Treat the detector priority score as prioritization only, not final severity.
- If the evidence is mostly volume-based, say that baseline comparison is important.
- Return true and false as real JSON booleans, not strings.
- Return only valid JSON. No markdown. No explanation outside JSON.
""".strip()

    user_payload = {
        "task": "Analyze this detector alert using general cybersecurity knowledge.",
        "required_json_schema": {
            "agent": "knowledge_llm",
            "node": "string",
            "alert_id": "string",
            "knowledge_confidence": "low | medium | high",
            "general_suspicion_level": "low | medium | high | unknown",
            "possible_attack_patterns": ["string"],
            "suspicious_indicators": ["string"],
            "benign_explanations": ["string"],
            "missing_information": ["string"],
            "requires_baseline_comparison": "boolean true | boolean false",
            "requires_final_decision_agent": "boolean true | boolean false",
            "knowledge_based_assessment": "string",
            "recommended_next_step": "string",
        },
        "current_alert": alert,
        "related_alert_history_for_same_node": related_history,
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
# JSON PARSING / NORMALIZATION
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

    return False


def normalize_choice(value: Any, allowed: List[str], default: str) -> str:
    if not isinstance(value, str):
        return default
    cleaned = value.strip().lower()
    return cleaned if cleaned in allowed else default


def normalize_analysis(analysis: Dict[str, Any], alert: Dict[str, Any]) -> Dict[str, Any]:
    node = alert.get("node")
    alert_id = alert.get("alert_id")

    defaults = {
        "agent": "knowledge_llm",
        "node": node,
        "alert_id": alert_id,
        "knowledge_confidence": "low",
        "general_suspicion_level": "unknown",
        "possible_attack_patterns": [],
        "suspicious_indicators": [],
        "benign_explanations": [],
        "missing_information": [],
        "requires_baseline_comparison": True,
        "requires_final_decision_agent": True,
        "knowledge_based_assessment": "",
        "recommended_next_step": "Send this knowledge analysis to the final decision agent together with baseline analysis.",
    }

    normalized = dict(defaults)
    normalized.update(analysis)

    # Force stable identity fields so bad model output cannot change them.
    normalized["agent"] = "knowledge_llm"
    normalized["node"] = node
    normalized["alert_id"] = alert_id

    normalized["knowledge_confidence"] = normalize_choice(
        normalized.get("knowledge_confidence"),
        ["low", "medium", "high"],
        "low",
    )
    normalized["general_suspicion_level"] = normalize_choice(
        normalized.get("general_suspicion_level"),
        ["low", "medium", "high", "unknown"],
        "unknown",
    )
    normalized["requires_baseline_comparison"] = normalize_boolean_like(
        normalized.get("requires_baseline_comparison")
    )
    normalized["requires_final_decision_agent"] = normalize_boolean_like(
        normalized.get("requires_final_decision_agent")
    )

    for key in [
        "possible_attack_patterns",
        "suspicious_indicators",
        "benign_explanations",
        "missing_information",
    ]:
        if not isinstance(normalized.get(key), list):
            normalized[key] = [str(normalized[key])]

    return normalized


# ==========================
# MOCK / RULE-BASED FALLBACK
# ==========================


def has_trigger(alert: Dict[str, Any], trigger_fragment: str) -> bool:
    trigger_ids = [trigger.get("id", "") for trigger in alert.get("triggers", [])]
    return any(trigger_fragment in trigger_id for trigger_id in trigger_ids)


def get_number(container: Dict[str, Any], key: str, default: float = 0.0) -> float:
    try:
        return float(container.get(key, default) or default)
    except (TypeError, ValueError):
        return default


def mock_knowledge_analysis(alert: Dict[str, Any], related_history: List[Dict[str, Any]]) -> Dict[str, Any]:
    node = alert.get("node")
    alert_id = alert.get("alert_id")
    features = alert.get("behavior_features", {})
    graph_metrics = alert.get("graph_metrics", {})

    possible_patterns: List[str] = []
    suspicious: List[str] = []
    benign: List[str] = []
    missing: List[str] = []

    dns_queries = get_number(features, "dns_queries")
    unique_domains = get_number(features, "unique_domains")
    failed_dns = get_number(features, "failed_dns_queries")
    unique_destinations = get_number(features, "unique_destination_ips")
    unique_ports = get_number(features, "unique_ports")
    bytes_sent = get_number(features, "total_bytes_sent")
    bytes_received = get_number(features, "total_bytes_received")
    weighted_out = get_number(graph_metrics, "weighted_out_degree")

    if has_trigger(alert, "high_dns_queries") or dns_queries > 0:
        suspicious.append(f"The alert contains high DNS activity ({dns_queries:g} DNS queries).")
        possible_patterns.append("DNS beaconing or automated repeated name resolution")

        if unique_domains <= 5 and failed_dns <= 5:
            benign.append(
                "DNS volume is high, but the number of unique domains and failed DNS queries is low; "
                "this can happen during benign repeated lookups or normal resolver-heavy activity."
            )
        else:
            possible_patterns.append("DGA-like behavior or DNS tunneling candidate")

    if has_trigger(alert, "many_unique_domains") or unique_domains >= 50:
        suspicious.append(f"The node queried many unique domains ({unique_domains:g}).")
        possible_patterns.append("DGA-like domain generation or broad automated browsing activity")

    if has_trigger(alert, "failed_dns_queries") or failed_dns >= 20:
        suspicious.append(f"The node has many failed DNS queries ({failed_dns:g}).")
        possible_patterns.append("Failed C2 lookup, DGA, typo-squatting sweep, or DNS misconfiguration")

    if has_trigger(alert, "high_out_degree") or unique_destinations >= 40:
        suspicious.append(f"The node contacted many unique destination IPs ({unique_destinations:g}).")
        possible_patterns.append("Host scanning, worm-like behavior, or broad outbound connection activity")

    if has_trigger(alert, "many_ports") or unique_ports >= 20:
        suspicious.append(f"The node used many destination ports ({unique_ports:g}).")
        possible_patterns.append("Port scanning, service discovery, or unusual multi-service communication")

    if has_trigger(alert, "large_bytes_sent") or bytes_sent >= 10_000_000:
        suspicious.append(f"The node sent a large amount of data ({bytes_sent:g} bytes).")
        possible_patterns.append("Data exfiltration candidate")

    if bytes_received >= 100_000_000:
        suspicious.append(f"The node received a large amount of data ({bytes_received:g} bytes).")
        benign.append("High inbound bytes can also be caused by benign downloads, updates, or streaming.")

    if has_trigger(alert, "high_weighted_out_degree") or weighted_out > 0:
        suspicious.append(f"The node has high total outgoing event volume ({weighted_out:g}).")
        benign.append(
            "High weighted outgoing volume is a generic signal; by itself it is not enough to identify an attack."
        )

    if related_history:
        suspicious.append(f"There are {len(related_history)} related previous alert(s) for the same node.")
        possible_patterns.append("Recurring anomalous behavior across time")

    if not suspicious:
        benign.append("The alert does not contain strong knowledge-based attack indicators from the provided fields.")

    if not alert.get("edge_context"):
        missing.append("Detailed edge context is missing or empty.")

    # Simple level based on the types of indicators present.
    if any(pattern in possible_patterns for pattern in ["Data exfiltration candidate", "DGA-like behavior or DNS tunneling candidate"]):
        suspicion_level = "high"
        confidence = "medium"
    elif suspicious:
        suspicion_level = "medium"
        confidence = "medium"
    else:
        suspicion_level = "low"
        confidence = "low"

    assessment = (
        "From general cybersecurity knowledge, this alert is worth review because it contains "
        "network behavior that can be associated with suspicious activity. However, this agent does not "
        "decide final maliciousness. Baseline comparison is needed to know whether this is unusual for "
        "the specific device."
    )

    return {
        "agent": "knowledge_llm",
        "node": node,
        "alert_id": alert_id,
        "knowledge_confidence": confidence,
        "general_suspicion_level": suspicion_level,
        "possible_attack_patterns": sorted(set(possible_patterns)),
        "suspicious_indicators": suspicious,
        "benign_explanations": benign,
        "missing_information": missing,
        "requires_baseline_comparison": True,
        "requires_final_decision_agent": True,
        "knowledge_based_assessment": assessment,
        "recommended_next_step": "Send this knowledge analysis to the final decision agent together with baseline analysis.",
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


def analyze_one_alert(
    alert: Dict[str, Any],
    history: List[Dict[str, Any]],
    config: Dict[str, Any],
) -> Dict[str, Any]:
    reduced_history = related_history_for_alert(
        alert,
        history,
        limit=config["related_history_limit"],
    )
    reduced_alert = reduce_alert_for_llm(alert)

    started_at = now_utc()
    provider = config["llm_provider"]
    model = config.get("llm_model") or "mock"

    if provider == "mock":
        analysis = mock_knowledge_analysis(reduced_alert, reduced_history)
        source = "mock_rule_based"
        error = None
    else:
        messages = build_messages(reduced_alert, reduced_history)
        try:
            llm_text = call_llm(messages, config)
            parsed = extract_json_object(llm_text)
            analysis = normalize_analysis(parsed, reduced_alert)
            source = provider
            error = None
        except Exception as exc:  # Keep pipeline alive and store what went wrong.
            error = str(exc)
            if config.get("fallback_to_mock_on_error", True):
                analysis = mock_knowledge_analysis(reduced_alert, reduced_history)
                source = "mock_rule_based_after_llm_error"
            else:
                analysis = {
                    "agent": "knowledge_llm",
                    "node": reduced_alert.get("node"),
                    "alert_id": reduced_alert.get("alert_id"),
                    "knowledge_confidence": "low",
                    "general_suspicion_level": "unknown",
                    "possible_attack_patterns": [],
                    "suspicious_indicators": [],
                    "benign_explanations": [],
                    "missing_information": [],
                    "requires_baseline_comparison": True,
                    "requires_final_decision_agent": True,
                    "knowledge_based_assessment": "LLM analysis failed and fallback was disabled.",
                    "recommended_next_step": "Fix LLM configuration and rerun knowledge_llm_agent.py.",
                }
                source = "llm_error_no_fallback"

    return {
        "type": "knowledge_llm_finding",
        "created_at": now_utc(),
        "started_at": started_at,
        "input_alert_id": reduced_alert.get("alert_id"),
        "node": reduced_alert.get("node"),
        "llm_provider": provider,
        "llm_model": model,
        "analysis_source": source,
        "llm_error": error,
        "related_history_count": len(reduced_history),
        "analysis": analysis,
    }


def main() -> None:
    config = load_config()

    print("[+] Starting Knowledge LLM Agent")
    print(f"[+] Project folder: {PROJECT_DIR}")
    print("[+] Reading alerts and related alert history from SQLite")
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
    history = load_database_alert_history(connection)

    inserted_results = []
    alerts_analyzed = 0
    related_history_items_loaded = 0

    for index, alert in enumerate(alerts, start=1):
        node = alert.get("node")
        alert_id = alert.get("alert_id")

        print(f"[+] Analyzing alert {index}/{len(alerts)}: {alert_id} | node={node}")

        result = analyze_one_alert(alert, history, config)
        alerts_analyzed += 1
        related_history_items_loaded += int(result.get("related_history_count", 0))
        with connection:
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO knowledge_findings (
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
    print("[+] Knowledge LLM analysis finished")
    print(f"[+] Alerts read: {alerts_read}")
    print(f"[+] Alerts skipped because finding already exists: {skipped_existing}")
    print(f"[+] Alerts analyzed: {alerts_analyzed}")
    print(f"[+] Related history items loaded: {related_history_items_loaded}")
    print(f"[+] Findings inserted into SQLite: {len(inserted_results)}")
    if export_written:
        print(f"[+] JSONL export written to: {OUTPUT_FILE}")
    else:
        print("[+] No new JSONL export records were needed")


if __name__ == "__main__":
    main()
