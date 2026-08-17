"""
Decision LLM Agent for an Agentic SOC project.

What it does:
- Reads alerts, Baseline Agent results, Knowledge Agent results, and history from SQLite
- Produces the final analyst-facing decision in SQLite
- Keeps decision_llm_findings.jsonl as a compatibility export

Important:
- This script does NOT execute response actions.
- It only recommends structured response actions for a later deterministic Executor Agent.
- The Executor Agent will handle dry-run mode and real integrations such as OPNsense.
- Detector priority_score is NOT severity. Severity is decided here using all agent evidence.

Supported LLM modes:
1. mock
   - No API key needed.
   - Uses simple rule-based logic so you can test the pipeline.

2. openai_compatible
   - Works with APIs that expose a /chat/completions style endpoint.

3. ollama
   - Works with a local Ollama server using /api/chat.

Configuration can be done using environment variables or llm_config.json.
Environment variables override llm_config.json.
"""

import json
import ipaddress
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from soc_db import connect_db, init_db, json_dumps, json_loads, utc_now_iso


# ==========================
# PATH CONFIGURATION
# ==========================

PROJECT_DIR = Path(__file__).resolve().parent

OUTPUT_FILE = PROJECT_DIR / "decision_llm_findings.jsonl"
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
    "alert_history_hours": 24,
    "max_related_history_records": 20,
    "overwrite_output_file": True,

    # If the LLM call fails, write a mock/rule-based decision instead of stopping.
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
        "alert_history_hours": env_int_or_config(merged, "ALERT_HISTORY_HOURS", "alert_history_hours", DEFAULT_CONFIG["alert_history_hours"]),
        "max_related_history_records": env_int_or_config(merged, "MAX_RELATED_HISTORY_RECORDS", "max_related_history_records", DEFAULT_CONFIG["max_related_history_records"]),
        "overwrite_output_file": env_bool_or_config(merged, "OVERWRITE_DECISION_LLM_OUTPUT", "overwrite_output_file", DEFAULT_CONFIG["overwrite_output_file"]),
        "fallback_to_mock_on_error": env_bool_or_config(merged, "FALLBACK_TO_MOCK_ON_ERROR", "fallback_to_mock_on_error", DEFAULT_CONFIG["fallback_to_mock_on_error"]),
    }

    if final_config["llm_provider"] == "ollama":
        final_config["llm_base_url"] = final_config["llm_base_url"] or "http://localhost:11434"
        final_config["llm_model"] = final_config["llm_model"] or "llama3.1"

    return final_config


# ==========================
# SQLITE INPUT LOADING
# ==========================

def load_pending_decision_inputs(
    connection: Any,
    limit: int,
) -> Tuple[List[Dict[str, Any]], int, int]:
    rows = connection.execute(
        """
        SELECT
            alerts.alert_json,
            alerts.created_at AS alert_created_at,
            baseline_findings.finding_json AS baseline_finding_json,
            knowledge_findings.finding_json AS knowledge_finding_json,
            decision_findings.alert_id AS existing_decision_id
        FROM alerts
        LEFT JOIN baseline_findings ON baseline_findings.alert_id = alerts.alert_id
        LEFT JOIN knowledge_findings ON knowledge_findings.alert_id = alerts.alert_id
        LEFT JOIN decision_findings ON decision_findings.alert_id = alerts.alert_id
        ORDER BY alerts.created_at, alerts.alert_id
        """
    ).fetchall()

    pending_inputs = []
    skipped_existing = 0
    for row in rows:
        if row["existing_decision_id"] is not None:
            skipped_existing += 1
            continue

        alert = json_loads(row["alert_json"])
        if not isinstance(alert, dict):
            print("[!] Skipped alert with invalid alert_json in SQLite")
            continue
        if alert.get("is_alert") is False:
            continue

        if limit <= 0 or len(pending_inputs) < limit:
            alert["_database_created_at"] = row["alert_created_at"]
            baseline_finding = json_loads(row["baseline_finding_json"])
            knowledge_finding = json_loads(row["knowledge_finding_json"])
            pending_inputs.append({
                "alert": alert,
                "baseline_finding": baseline_finding if isinstance(baseline_finding, dict) else None,
                "knowledge_finding": knowledge_finding if isinstance(knowledge_finding, dict) else None,
            })

    return pending_inputs, len(rows), skipped_existing


def load_database_alert_history(connection: Any) -> List[Dict[str, Any]]:
    history = []
    rows = connection.execute(
        """
        SELECT alerts.alert_json, alerts.created_at, decision_findings.decision_json
        FROM alerts
        LEFT JOIN decision_findings ON decision_findings.alert_id = alerts.alert_id
        ORDER BY alerts.created_at, alerts.alert_id
        """
    ).fetchall()
    for row in rows:
        alert = json_loads(row["alert_json"])
        if not isinstance(alert, dict):
            continue

        window = alert.get("window", {})
        triggers = alert.get("triggers", [])
        stored_finding = json_loads(row["decision_json"])
        stored_decision = stored_finding.get("decision") if isinstance(stored_finding, dict) else None
        history.append({
            "alert_id": alert.get("alert_id"),
            "node": alert.get("node"),
            "window_id": window.get("window_id"),
            "window_start": window.get("window_start"),
            "window_end": window.get("window_end"),
            "window_start_ts": window.get("window_start_ts"),
            "window_end_ts": window.get("window_end_ts"),
            "created_at": row["created_at"],
            "priority_score": alert.get("priority_score"),
            "trigger_ids": [trigger.get("id") for trigger in triggers if trigger.get("id")],
            "trigger_categories": sorted({
                trigger.get("category") for trigger in triggers if trigger.get("category")
            }),
            "repeat_signature": alert.get("repeat_signature"),
            "graph_metrics": alert.get("graph_metrics", {}),
            "behavior_features": alert.get("behavior_features", {}),
            "suspicious_outgoing_edges": alert.get("edge_context", {}).get("suspicious_outgoing_edges", []),
            "suspicious_incoming_edges": alert.get("edge_context", {}).get("suspicious_incoming_edges", []),
            "peer_decision": stored_decision if isinstance(stored_decision, dict) else None,
        })
    return history


def load_all_database_decisions(connection: Any) -> List[Dict[str, Any]]:
    decisions = []
    rows = connection.execute(
        "SELECT decision_json FROM decision_findings ORDER BY id"
    ).fetchall()
    for row in rows:
        decision = json_loads(row["decision_json"])
        if isinstance(decision, dict):
            decisions.append(decision)
    return decisions


# ==========================
# HISTORY CORRELATION
# ==========================

def get_alert_window_end_ts(alert: Dict[str, Any]) -> Optional[float]:
    window = alert.get("window", {})
    value = window.get("window_end_ts") or alert.get("window_end_ts")
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def get_trigger_ids_from_alert(alert: Dict[str, Any]) -> Set[str]:
    trigger_ids: Set[str] = set()

    if isinstance(alert.get("trigger_ids"), list):
        trigger_ids.update(str(item) for item in alert.get("trigger_ids", []))

    for trigger in alert.get("triggers", []):
        trigger_id = trigger.get("id")
        if trigger_id:
            trigger_ids.add(str(trigger_id))

    return trigger_ids


def get_trigger_ids_from_history(record: Dict[str, Any]) -> Set[str]:
    return set(str(item) for item in record.get("trigger_ids", []) if item)


def get_trigger_categories_from_alert(alert: Dict[str, Any]) -> Set[str]:
    return {
        str(trigger.get("category"))
        for trigger in alert.get("triggers", [])
        if trigger.get("category")
    }


def get_trigger_categories_from_history(record: Dict[str, Any]) -> Set[str]:
    return set(str(item) for item in record.get("trigger_categories", []) if item)


def filter_related_history(
    history: List[Dict[str, Any]],
    current_alert: Dict[str, Any],
    hours: int,
    max_records: int,
) -> List[Dict[str, Any]]:
    current_alert_id = current_alert.get("alert_id")
    current_node = current_alert.get("node")
    current_ts = get_alert_window_end_ts(current_alert)
    current_triggers = get_trigger_ids_from_alert(current_alert)
    current_categories = get_trigger_categories_from_alert(current_alert)
    current_repeat_signature = current_alert.get("repeat_signature")
    current_created_at = current_alert.get("_database_created_at")
    cutoff = current_ts - (hours * 3600) if current_ts is not None else None
    current_created_dt = None
    if current_created_at:
        try:
            current_created_dt = datetime.fromisoformat(str(current_created_at))
        except ValueError:
            pass
    related = []

    for record in history:
        if record.get("alert_id") == current_alert_id:
            continue

        record_ts_float = None
        try:
            if record.get("window_end_ts") is not None:
                record_ts_float = float(record["window_end_ts"])
        except (TypeError, ValueError):
            pass

        earlier_window = bool(
            current_ts is not None
            and record_ts_float is not None
            and record_ts_float < current_ts
            and cutoff is not None
            and record_ts_float >= cutoff
        )
        record_created_dt = None
        if record.get("created_at"):
            try:
                record_created_dt = datetime.fromisoformat(str(record["created_at"]))
            except ValueError:
                pass
        earlier_created = bool(
            current_created_dt is not None
            and record_created_dt is not None
            and current_created_dt - timedelta(hours=hours)
            <= record_created_dt
            < current_created_dt
        )
        same_window = bool(
            current_alert.get("window", {}).get("window_id")
            and record.get("window_id") == current_alert.get("window", {}).get("window_id")
        )
        current_edges = (
            current_alert.get("edge_context", {}).get("suspicious_outgoing_edges", [])
            + current_alert.get("edge_context", {}).get("suspicious_incoming_edges", [])
        )
        record_edges = record.get("suspicious_outgoing_edges", []) + record.get("suspicious_incoming_edges", [])
        same_edge = any(
            left.get("source") == right.get("source") and left.get("target") == right.get("target")
            for left in current_edges for right in record_edges
        )
        same_window_peer = same_window and same_edge
        if not earlier_window and not earlier_created and not same_window_peer:
            continue

        same_node = current_node is not None and record.get("node") == current_node
        shared_trigger = bool(current_triggers.intersection(get_trigger_ids_from_history(record)))
        shared_category = bool(
            current_categories.intersection(get_trigger_categories_from_history(record))
        )
        same_signature = bool(current_repeat_signature and record.get("repeat_signature") == current_repeat_signature)

        if same_node or shared_trigger or shared_category or same_signature or same_window_peer:
            related.append(record)

    related.sort(key=lambda item: item.get("window_end_ts", 0), reverse=True)
    return related[:max_records]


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
        "is_alert": alert.get("is_alert"),
        "priority_score": alert.get("priority_score"),
        "min_priority_score_to_alert": alert.get("min_priority_score_to_alert"),
        "decision_logic": alert.get("decision_logic"),
        "window": alert.get("window", {}),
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


def reduce_agent_finding_for_llm(finding: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not finding:
        return None

    return {
        "type": finding.get("type"),
        "input_alert_id": finding.get("input_alert_id"),
        "node": finding.get("node"),
        "llm_provider": finding.get("llm_provider"),
        "llm_model": finding.get("llm_model"),
        "analysis_source": finding.get("analysis_source"),
        "llm_error": finding.get("llm_error"),
        "baseline_available": finding.get("baseline_available"),
        "baseline_status": finding.get("baseline_status"),
        "related_history_count": finding.get("related_history_count"),
        "analysis": finding.get("analysis", {}),
    }


def reduce_history_record_for_llm(record: Dict[str, Any]) -> Dict[str, Any]:
    return {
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
        "suspicious_edge_count": record.get("suspicious_edge_count", 0),
        "suspicious_outgoing_edges": keep_first(record.get("suspicious_outgoing_edges", []), 5),
        "suspicious_incoming_edges": keep_first(record.get("suspicious_incoming_edges", []), 5),
        "peer_decision": record.get("peer_decision"),
    }


# ==========================
# GENERAL SOC CALIBRATION
# ==========================

def is_internal_ip(value: Any) -> bool:
    try:
        address = ipaddress.ip_address(str(value))
        if address.version == 4:
            private_networks = (
                ipaddress.ip_network("10.0.0.0/8"),
                ipaddress.ip_network("172.16.0.0/12"),
                ipaddress.ip_network("192.168.0.0/16"),
                ipaddress.ip_network("169.254.0.0/16"),
                ipaddress.ip_network("127.0.0.0/8"),
            )
            return any(address in network for network in private_networks)
        return address.is_private or address.is_link_local or address.is_loopback
    except ValueError:
        return False


def numeric_value(mapping: Any, *keys: str) -> float:
    """Find the first numeric structured field by key, including nested evidence."""
    if not isinstance(mapping, dict):
        return 0.0
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
    for value in mapping.values():
        if isinstance(value, dict):
            found = numeric_value(value, *keys)
            if found:
                return found
    return 0.0


def text_tokens(value: Any) -> str:
    if isinstance(value, dict):
        return " ".join(text_tokens(item) for item in value.values())
    if isinstance(value, list):
        return " ".join(text_tokens(item) for item in value)
    return str(value or "").lower()


def build_evidence_calibration(
    alert: Dict[str, Any],
    baseline_finding: Optional[Dict[str, Any]],
    knowledge_finding: Optional[Dict[str, Any]],
    related_history: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Classify broad SOC evidence without exact IP/domain or dataset rules."""
    strong: List[str] = []
    benign: List[str] = []
    adjustments: List[str] = []
    trigger_text = text_tokens(alert.get("triggers", []))
    features = alert.get("behavior_features", {})
    metrics = alert.get("graph_metrics", {})
    context = alert.get("node_context", {})
    edges = alert.get("edge_context", {})
    baseline = extract_analysis(baseline_finding)
    knowledge = extract_analysis(knowledge_finding)

    dns_queries = numeric_value(features, "dns_queries", "dns_query_count")
    unique_domains = numeric_value(features, "unique_domains", "unique_domain_count")
    failed_dns = numeric_value(features, "failed_dns_queries", "dns_failures")
    http_requests = numeric_value(features, "http_requests", "http_request_count")
    unique_ports = numeric_value(features, "unique_ports", "unique_port_count") or len(context.get("ports", []))
    destination_count = numeric_value(metrics, "out_degree") or len(alert.get("neighbors", {}).get("outgoing_destinations", []))

    if "dns" in trigger_text and sum((dns_queries > 0, unique_domains > 0, failed_dns > 0)) >= 2:
        strong.append("multi-signal DNS anomaly or tunneling-like behavior")
    if any(token in trigger_text for token in ("scan", "recon", "port_sweep", "host_sweep")) or (unique_ports >= 10 and destination_count >= 10):
        strong.append("broad port/host scanning or reconnaissance behavior")
    if "http" in trigger_text and (http_requests > 0 or any(token in trigger_text for token in ("exploit", "probe", "admin", "login"))):
        strong.append("HTTP attack or probing indicators")
    user_agent_text = text_tokens(context.get("user_agents", []))
    offensive_tool_user_agent = any(
        tool in user_agent_text
        for tool in ("sqlmap", "nikto", "masscan", "curl", "python-requests")
    )

    node = alert.get("node")
    internal_node = is_internal_ip(node)
    outbound_bytes = 0.0
    inbound_bytes = 0.0
    external_outbound = False
    secondary_edge = False
    for edge in edges.get("top_outgoing_edges", []) + edges.get("suspicious_outgoing_edges", []):
        sent = numeric_value(edge, "bytes_sent")
        received = numeric_value(edge, "bytes_received")
        outbound_bytes = max(outbound_bytes, sent)
        inbound_bytes = max(inbound_bytes, received)
        if internal_node and edge.get("target") and not is_internal_ip(edge.get("target")):
            external_outbound = True
    if internal_node and external_outbound and outbound_bytes >= max(1_000_000, inbound_bytes * 3):
        strong.append("large asymmetric outbound transfer from an internal host to an external destination")
    if not internal_node:
        current_window_id = alert.get("window", {}).get("window_id")
        incoming_internal_sources = {
            edge.get("source") for edge in edges.get("suspicious_incoming_edges", [])
            if is_internal_ip(edge.get("source"))
        }
        # Only weaken a destination mirror when a matching internal source-side
        # alert is actually present. Same-window correlation is not inferred.
        for record in related_history:
            same_window = current_window_id and record.get("window_id") == current_window_id
            matching_source = record.get("node") in incoming_internal_sources
            matching_target = any(
                edge.get("target") == node
                for edge in record.get("suspicious_outgoing_edges", [])
            )
            if same_window and matching_source and matching_target:
                secondary_edge = True
                adjustments.append("public destination-side edge alert correlated with the internal source-side incident")
                peer_decision = record.get("peer_decision") or {}
                if peer_decision.get("final_verdict") in {"benign", "likely_benign"}:
                    benign.append("same-window internal source-side incident has a benign calibrated decision")
                break

    baseline_status = str((baseline_finding or {}).get("baseline_status") or baseline.get("baseline_status") or "missing").lower()
    baseline_unusual = baseline.get("is_behavior_unusual_for_this_device") is True
    baseline_normal = baseline.get("is_behavior_unusual_for_this_device") is False
    baseline_strength = baseline_status if baseline_status in {"mature", "usable_limited", "learning"} else "missing"
    knowledge_level = str(knowledge.get("general_suspicion_level", "unknown")).lower()
    knowledge_confidence = str(knowledge.get("knowledge_confidence", "unknown")).lower()

    if baseline_unusual:
        strong.append(f"behavior is unusual against a {baseline_strength} device baseline")
    elif baseline_normal:
        benign.append(f"behavior is normal for the device according to a {baseline_strength} baseline")
    if knowledge_level in {"high", "critical"}:
        strong.append(f"Knowledge Agent reports {knowledge_level} general suspicion")
    elif knowledge_level in {"low", "informational"} and knowledge.get("benign_explanations"):
        benign.append("Knowledge Agent gives low suspicion with specific benign context")

    knowledge_text = text_tokens(knowledge)
    benign_style_terms = ("update", "package", "download", "cdn", "developer", "telemetry", "cloud service", "routine")
    if knowledge_level in {"low", "informational"} and any(term in knowledge_text for term in benign_style_terms):
        benign.append("trusted update/CDN/developer-tooling style behavior is plausibly explained")
    if inbound_bytes > outbound_bytes * 3 and not any("outbound transfer" in item for item in strong):
        benign.append("traffic is predominantly an inbound download rather than an outbound upload")
    if related_history:
        strong.append(f"{len(related_history)} related earlier alert(s) provide correlation context")

    serious = [item for item in strong if not item.startswith("behavior is unusual") and "related earlier" not in item]
    independent_strong = len(serious)
    strong_benign_context = len(benign) >= 2 and knowledge_level in {"low", "informational"}
    direction = (
        "secondary_public_destination" if secondary_edge else
        "internal_to_external_outbound" if external_outbound else
        "internal_node" if internal_node else "external_or_unknown_node"
    )
    return {
        "strong_indicators": list(dict.fromkeys(strong)),
        "benign_indicators": list(dict.fromkeys(benign)),
        "baseline_strength": baseline_strength,
        "baseline_unusual": baseline_unusual,
        "knowledge_suspicion": knowledge_level,
        "knowledge_confidence": knowledge_confidence,
        "direction_context": direction,
        "independent_strong_indicator_count": independent_strong,
        "strong_benign_context": strong_benign_context,
        "secondary_edge_alert": secondary_edge,
        "offensive_tool_user_agent": offensive_tool_user_agent,
        "adjustments": adjustments,
    }


# ==========================
# PROMPT BUILDING
# ==========================

def build_messages(
    alert: Dict[str, Any],
    baseline_finding: Optional[Dict[str, Any]],
    knowledge_finding: Optional[Dict[str, Any]],
    related_history: List[Dict[str, Any]],
) -> List[Dict[str, str]]:
    calibration = build_evidence_calibration(alert, baseline_finding, knowledge_finding, related_history)
    system_prompt = """
You are the Final Decision Agent in an Agentic SOC system.

Your job is to combine:
1. The original detector alert
2. The Baseline Agent result
3. The Knowledge Agent result
4. Related alert history

Important rules:
- The detector priority_score is for queue priority only. It is NOT severity.
- The detector is a pre-filter, not a final verdict.
- The Baseline Agent answers whether the behavior is unusual for this specific device.
- The Knowledge Agent answers what the behavior could mean in cybersecurity generally.
- Balance device-specific baseline evidence with general cybersecurity evidence.
- Do not overreact to benign noisy infrastructure, routine downloads, or well-explained update/CDN/tooling patterns.
- Do not underreact to strong multi-signal DNS, scanning, HTTP probing, or outbound-transfer evidence.
- A missing baseline lowers confidence but does not automatically make the verdict unknown.
- Use unknown sparingly, only when evidence is genuinely insufficient or materially conflicting.
- Explain both suspicious evidence and benign context in the corresponding output fields.
- Treat a public destination-side alert as correlated/secondary when the same outbound edge is better explained by an internal source-side incident.
- Alert history shows repetition/correlation, not normality by itself.
- Repeated alerts may mean benign repeated behavior OR persistent suspicious behavior. Do not assume either without evidence.
- Do not invent evidence that is not in the inputs.
- If Baseline and Knowledge disagree, explain the disagreement clearly.
- Do not execute any response action. Only recommend structured actions for the later Executor Agent.
- The Executor Agent is deterministic and may run in dry-run mode. Do not mention administrator approval.
- Automated containment/blocking should only be recommended when evidence is strong.
- Use only the supported executor action types listed in the schema.
- If a needed response is outside supported capabilities, use unsupported_action and explain it in unsupported_response_requests.
- A SOC-style report is required for every incident, even when no response action is needed.
- Notify the analyst when the incident requires attention, when an executor action is recommended, when an action is unsupported, or when severity is medium/high/critical.
- Return true and false as real JSON booleans, not strings.
- Return only valid JSON. No markdown. No explanation outside JSON.
""".strip()

    user_payload = {
        "task": (
            "Make the final SOC decision for this alert using the detector alert, "
            "baseline analysis, knowledge analysis, and related alert history. "
            "Also recommend only the supported executor actions."
        ),
        "supported_executor_actions": [
            "no_action",
            "report_only",
            "notify_analyst",
            "block_ip",
            "unblock_ip",
            "quarantine_host",
            "block_domain",
            "unsupported_action",
        ],
        "response_action_meanings": {
            "no_action": "No response action is needed. The report writer will still create an incident report.",
            "report_only": "Create a SOC-style report only.",
            "notify_analyst": "Create/send an analyst notification.",
            "block_ip": "Ask the Executor to block a source or destination IP using the configured firewall integration.",
            "unblock_ip": "Ask the Executor to remove an IP from the configured blocklist.",
            "quarantine_host": "Ask the Executor to quarantine a host IP using the configured firewall/quarantine integration.",
            "block_domain": "Ask the Executor to block a domain using the configured DNS/domain blocking integration.",
            "unsupported_action": "The needed response is outside current executor capability and requires manual action.",
        },
        "required_json_schema": {
            "agent": "decision_llm",
            "node": "string",
            "alert_id": "string",
            "final_verdict": "benign | likely_benign | suspicious | likely_malicious | unknown",
            "severity": "informational | low | medium | high | critical | unknown",
            "confidence": "low | medium | high",
            "should_notify_analyst": "boolean true | boolean false",
            "should_trigger_response": "boolean true | boolean false",
            "recommended_response_type": (
                "none | report_only | monitor | investigate | block_ip | unblock_ip | "
                "quarantine_host | block_domain | unsupported_action | unknown"
            ),
            "report_required": "boolean true",
            "notification_required": "boolean true | boolean false",
            "response_actions": [
                {
                    "action_type": (
                        "no_action | report_only | notify_analyst | block_ip | unblock_ip | "
                        "quarantine_host | block_domain | unsupported_action"
                    ),
                    "target_type": "none | source_ip | destination_ip | host_ip | domain | analyst | report | unknown",
                    "target_value": "string",
                    "reason": "string",
                    "urgency": "low | medium | high | critical",
                    "requires_executor": "boolean true | boolean false"
                }
            ],
            "unsupported_response_requests": ["string"],
            "baseline_summary": "string",
            "knowledge_summary": "string",
            "history_summary": "string",
            "evidence_supporting_suspicion": ["string"],
            "evidence_supporting_benign": ["string"],
            "key_uncertainties": ["string"],
            "final_reasoning_summary": "string",
            "recommended_next_steps": ["string"],
        },
        "current_alert": alert,
        "baseline_agent_result": baseline_finding,
        "knowledge_agent_result": knowledge_finding,
        "related_alert_history": related_history,
        "general_soc_calibration_hints": calibration,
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


def normalize_boolean_like(value: Any) -> bool:
    if isinstance(value, bool):
        return value

    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized == "true":
            return True
        if normalized == "false":
            return False

    return False


def normalize_enum(value: Any, allowed: Set[str], default: str) -> str:
    if not isinstance(value, str):
        return default
    normalized = value.strip().lower()
    return normalized if normalized in allowed else default


def ensure_string_list(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    if value is None:
        return []
    return [str(value)]


SUPPORTED_RESPONSE_TYPES = {
    "none",
    "report_only",
    "monitor",
    "investigate",
    "block_ip",
    "unblock_ip",
    "quarantine_host",
    "block_domain",
    "unsupported_action",
    "unknown",
}

SUPPORTED_EXECUTOR_ACTIONS = {
    "no_action",
    "report_only",
    "notify_analyst",
    "block_ip",
    "unblock_ip",
    "quarantine_host",
    "block_domain",
    "unsupported_action",
}

SUPPORTED_TARGET_TYPES = {
    "none",
    "source_ip",
    "destination_ip",
    "host_ip",
    "domain",
    "analyst",
    "report",
    "unknown",
}

SUPPORTED_URGENCY_LEVELS = {"low", "medium", "high", "critical"}


def normalize_action_type(value: Any) -> str:
    return normalize_enum(value, SUPPORTED_EXECUTOR_ACTIONS, "unsupported_action")


def normalize_target_type(value: Any) -> str:
    return normalize_enum(value, SUPPORTED_TARGET_TYPES, "unknown")


def normalize_urgency(value: Any, severity: str = "low") -> str:
    if severity in SUPPORTED_URGENCY_LEVELS:
        default = severity
    elif severity in {"informational", "unknown"}:
        default = "low"
    else:
        default = "low"

    return normalize_enum(value, SUPPORTED_URGENCY_LEVELS, default)


def action_requires_executor(action_type: str) -> bool:
    return action_type in {"block_ip", "unblock_ip", "quarantine_host", "block_domain"}


def default_target_for_action(action_type: str, alert: Dict[str, Any]) -> Dict[str, str]:
    node = str(alert.get("node") or "")

    if action_type in {"block_ip", "unblock_ip"}:
        return {"target_type": "host_ip", "target_value": node}

    if action_type == "quarantine_host":
        return {"target_type": "host_ip", "target_value": node}

    if action_type == "notify_analyst":
        return {"target_type": "analyst", "target_value": "soc_analyst"}

    if action_type == "report_only":
        return {"target_type": "report", "target_value": "incident_report"}

    return {"target_type": "none", "target_value": ""}


def normalize_response_actions(
    value: Any,
    alert: Dict[str, Any],
    severity: str,
) -> List[Dict[str, Any]]:
    actions: List[Dict[str, Any]] = []

    if not isinstance(value, list):
        return actions

    for item in value:
        if not isinstance(item, dict):
            continue

        action_type = normalize_action_type(item.get("action_type"))
        default_target = default_target_for_action(action_type, alert)

        target_type = normalize_target_type(item.get("target_type") or default_target["target_type"])
        target_value = str(item.get("target_value") or default_target["target_value"] or "")

        action = {
            "action_type": action_type,
            "target_type": target_type,
            "target_value": target_value,
            "reason": str(item.get("reason") or "No reason provided by Decision Agent."),
            "urgency": normalize_urgency(item.get("urgency"), severity),
            "requires_executor": action_requires_executor(action_type),
        }

        actions.append(action)

    return actions


def build_default_response_actions(
    recommended_response_type: str,
    should_notify_analyst: bool,
    should_trigger_response: bool,
    alert: Dict[str, Any],
    severity: str,
) -> List[Dict[str, Any]]:
    actions: List[Dict[str, Any]] = []

    if recommended_response_type in {"block_ip", "unblock_ip", "quarantine_host", "block_domain"}:
        default_target = default_target_for_action(recommended_response_type, alert)
        actions.append(
            {
                "action_type": recommended_response_type,
                "target_type": default_target["target_type"],
                "target_value": default_target["target_value"],
                "reason": f"Decision Agent recommended {recommended_response_type}.",
                "urgency": normalize_urgency(None, severity),
                "requires_executor": True,
            }
        )

    elif should_trigger_response:
        actions.append(
            {
                "action_type": "unsupported_action",
                "target_type": "unknown",
                "target_value": "",
                "reason": "Decision Agent requested a response, but no supported executor action was provided.",
                "urgency": normalize_urgency(None, severity),
                "requires_executor": False,
            }
        )

    elif recommended_response_type in {"monitor", "investigate", "report_only"}:
        actions.append(
            {
                "action_type": "report_only",
                "target_type": "report",
                "target_value": "incident_report",
                "reason": f"Decision Agent recommended {recommended_response_type}; no automated containment action required.",
                "urgency": normalize_urgency(None, severity),
                "requires_executor": False,
            }
        )

    else:
        actions.append(
            {
                "action_type": "no_action",
                "target_type": "none",
                "target_value": "",
                "reason": "Decision Agent did not recommend a response action.",
                "urgency": "low",
                "requires_executor": False,
            }
        )

    if should_notify_analyst and not any(action["action_type"] == "notify_analyst" for action in actions):
        actions.append(
            {
                "action_type": "notify_analyst",
                "target_type": "analyst",
                "target_value": "soc_analyst",
                "reason": "Decision Agent marked this incident for analyst notification.",
                "urgency": normalize_urgency(None, severity),
                "requires_executor": False,
            }
        )

    return actions


def response_actions_need_notification(actions: List[Dict[str, Any]]) -> bool:
    for action in actions:
        if action.get("action_type") in {
            "notify_analyst",
            "block_ip",
            "unblock_ip",
            "quarantine_host",
            "block_domain",
            "unsupported_action",
        }:
            return True
    return False


def normalize_decision(
    decision: Dict[str, Any],
    alert: Dict[str, Any],
    baseline_finding: Optional[Dict[str, Any]],
    knowledge_finding: Optional[Dict[str, Any]],
    related_history: List[Dict[str, Any]],
) -> Dict[str, Any]:
    node = alert.get("node")
    alert_id = alert.get("alert_id")

    defaults = {
        "agent": "decision_llm",
        "node": node,
        "alert_id": alert_id,
        "final_verdict": "unknown",
        "severity": "unknown",
        "confidence": "low",
        "should_notify_analyst": False,
        "should_trigger_response": False,
        "recommended_response_type": "unknown",
        "report_required": True,
        "notification_required": False,
        "response_actions": [],
        "unsupported_response_requests": [],
        "baseline_summary": "Baseline Agent result was not available.",
        "knowledge_summary": "Knowledge Agent result was not available.",
        "history_summary": f"Related alert history records provided: {len(related_history)}.",
        "evidence_supporting_suspicion": [],
        "evidence_supporting_benign": [],
        "key_uncertainties": [],
        "final_reasoning_summary": "Decision was incomplete.",
        "recommended_next_steps": [],
    }

    normalized = dict(defaults)
    normalized.update(decision)

    # Stable identity fields should come from the pipeline, not from the model.
    normalized["agent"] = "decision_llm"
    normalized["node"] = node
    normalized["alert_id"] = alert_id

    normalized["final_verdict"] = normalize_enum(
        normalized.get("final_verdict"),
        {"benign", "likely_benign", "suspicious", "likely_malicious", "unknown"},
        "unknown",
    )
    normalized["severity"] = normalize_enum(
        normalized.get("severity"),
        {"informational", "low", "medium", "high", "critical", "unknown"},
        "unknown",
    )
    normalized["confidence"] = normalize_enum(
        normalized.get("confidence"),
        {"low", "medium", "high"},
        "low",
    )
    normalized["recommended_response_type"] = normalize_enum(
        normalized.get("recommended_response_type"),
        SUPPORTED_RESPONSE_TYPES,
        "unknown",
    )

    normalized["should_notify_analyst"] = normalize_boolean_like(normalized.get("should_notify_analyst"))
    normalized["should_trigger_response"] = normalize_boolean_like(normalized.get("should_trigger_response"))

    # A SOC-style report is always required for every incident.
    normalized["report_required"] = True

    normalized["response_actions"] = normalize_response_actions(
        normalized.get("response_actions"),
        alert,
        normalized["severity"],
    )

    if not normalized["response_actions"]:
        normalized["response_actions"] = build_default_response_actions(
            normalized["recommended_response_type"],
            normalized["should_notify_analyst"],
            normalized["should_trigger_response"],
            alert,
            normalized["severity"],
        )

    # If an executor action is recommended, make sure should_trigger_response is true.
    if any(action_requires_executor(action.get("action_type", "")) for action in normalized["response_actions"]):
        normalized["should_trigger_response"] = True

    # Notify on explicit analyst notification, actual executor action, unsupported action, or medium+ severity.
    severity_requires_notification = normalized["severity"] in {"medium", "high", "critical"}
    normalized["notification_required"] = (
        normalize_boolean_like(normalized.get("notification_required"))
        or normalized["should_notify_analyst"]
        or response_actions_need_notification(normalized["response_actions"])
        or severity_requires_notification
    )
    normalized["should_notify_analyst"] = normalized["notification_required"]

    for key in [
        "unsupported_response_requests",
        "evidence_supporting_suspicion",
        "evidence_supporting_benign",
        "key_uncertainties",
        "recommended_next_steps",
    ]:
        normalized[key] = ensure_string_list(normalized.get(key))

    return normalized


def apply_decision_calibration(
    decision: Dict[str, Any],
    alert: Dict[str, Any],
    baseline_finding: Optional[Dict[str, Any]],
    knowledge_finding: Optional[Dict[str, Any]],
    related_history: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Apply explainable SOC guardrails without dataset-specific identities."""
    calibrated = dict(decision)
    evidence = build_evidence_calibration(alert, baseline_finding, knowledge_finding, related_history)
    adjustments = list(evidence["adjustments"])
    strong_count = int(evidence["independent_strong_indicator_count"])
    strong_benign = bool(evidence["strong_benign_context"])
    baseline_strength = evidence["baseline_strength"]

    severity_rank = {"unknown": 0, "informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
    confidence_rank = {"low": 1, "medium": 2, "high": 3}

    def raise_severity(minimum: str) -> None:
        if severity_rank.get(calibrated.get("severity", "unknown"), 0) < severity_rank[minimum]:
            adjustments.append(f"severity raised to {minimum} by multi-signal evidence floor")
            calibrated["severity"] = minimum

    def raise_confidence(minimum: str) -> None:
        if confidence_rank.get(calibrated.get("confidence", "low"), 1) < confidence_rank[minimum]:
            adjustments.append(f"confidence raised to {minimum} because independent evidence agrees")
            calibrated["confidence"] = minimum

    # A baseline absence changes certainty, not the meaning of concerning traffic.
    if strong_count >= 1 and not strong_benign:
        if calibrated.get("final_verdict") in {"unknown", "benign", "likely_benign"}:
            calibrated["final_verdict"] = "suspicious"
            adjustments.append("verdict floored at suspicious by strong behavioral evidence")
        raise_severity("medium")
        if strong_count >= 2 or baseline_strength in {"mature", "usable_limited"}:
            raise_confidence("medium")

    # Multiple independent malicious categories should never remain low/low.
    if strong_count >= 2 and not strong_benign:
        raise_severity("medium")
        raise_confidence("medium")

    # Strong benign agreement reduces alert fatigue, unless serious evidence remains.
    if strong_benign and strong_count == 0:
        if calibrated.get("final_verdict") not in {"benign", "likely_benign"}:
            calibrated["final_verdict"] = "likely_benign"
            adjustments.append("verdict downgraded because baseline/knowledge context supports benign noisy behavior")
        calibrated["severity"] = "low"
        calibrated["should_trigger_response"] = False
        calibrated["recommended_response_type"] = "report_only"
        calibrated["notification_required"] = bool(evidence["baseline_unusual"])
        calibrated["should_notify_analyst"] = bool(evidence["baseline_unusual"])
        calibrated["response_actions"] = [{
            "action_type": "report_only", "target_type": "report", "target_value": "incident_report",
            "reason": "Strong benign context and no serious malicious indicator; retain a report for audit.",
            "urgency": "low", "requires_executor": False,
        }]

    # Destination-side mirrors are correlated rather than independent containment cases.
    if evidence["secondary_edge_alert"]:
        peer_benign = any("source-side incident has a benign" in item for item in evidence["benign_indicators"])
        if peer_benign:
            calibrated["final_verdict"] = "likely_benign"
        elif calibrated.get("final_verdict") == "unknown":
            calibrated["final_verdict"] = "suspicious"
        calibrated["severity"] = "low"
        calibrated["should_trigger_response"] = False
        calibrated["recommended_response_type"] = "report_only"
        calibrated["notification_required"] = False
        calibrated["should_notify_analyst"] = False
        calibrated["response_actions"] = [{
            "action_type": "report_only", "target_type": "report", "target_value": "incident_report",
            "reason": "Correlated destination-side edge alert; investigate the internal source-side incident as primary.",
            "urgency": "low", "requires_executor": False,
        }]

    # Keep the final response flag, recommendation, and executor actions aligned.
    # Containment is reserved for a high-confidence malicious internal source;
    # destination/victim alerts and benign activity remain review-only.
    strong_indicators = evidence["strong_indicators"]
    internal_source_categories = {
        "dns_or_exfiltration": any(
            "DNS anomaly or tunneling-like" in item or "outbound transfer" in item
            for item in strong_indicators
        ),
        "offensive_scanning": any(
            "scanning or reconnaissance" in item or "HTTP attack or probing" in item
            for item in strong_indicators
        ),
    }
    edge_context = alert.get("edge_context", {})
    suspicious_outgoing = edge_context.get("suspicious_outgoing_edges", [])
    suspicious_incoming = edge_context.get("suspicious_incoming_edges", [])
    internal_source = (
        is_internal_ip(alert.get("node"))
        and bool(suspicious_outgoing)
        and any(internal_source_categories.values())
    )
    internal_target = (
        is_internal_ip(alert.get("node"))
        and bool(suspicious_incoming)
        and not bool(suspicious_outgoing)
    )
    web_scan_evidence = any(
        "scanning or reconnaissance" in item or "HTTP attack or probing" in item
        for item in strong_indicators
    )
    offensive_web_scan_source = (
        internal_source
        and web_scan_evidence
        and bool(evidence["offensive_tool_user_agent"])
    )
    high_confidence_malicious = (
        calibrated.get("final_verdict") == "likely_malicious"
        and calibrated.get("confidence") == "high"
    )

    if offensive_web_scan_source:
        calibrated["final_verdict"] = "likely_malicious"
        calibrated["severity"] = "high"
        calibrated["confidence"] = "high"
        high_confidence_malicious = True
        adjustments.append("offensive-tool HTTP scanning source classified as high-confidence malicious")

    if high_confidence_malicious and internal_source:
        response_reason = (
            "High-confidence malicious behavior originates from this internal host; "
            "quarantine is recommended for the demo containment workflow."
        )
        calibrated["should_trigger_response"] = True
        calibrated["recommended_response_type"] = "quarantine_host"
        calibrated["should_notify_analyst"] = True
        calibrated["notification_required"] = True
        calibrated["response_actions"] = [
            {
                "action_type": "quarantine_host", "target_type": "host_ip",
                "target_value": str(alert.get("node") or ""), "reason": response_reason,
                "urgency": "high", "requires_executor": True,
            },
            {
                "action_type": "notify_analyst", "target_type": "analyst",
                "target_value": "soc_analyst", "reason": response_reason,
                "urgency": "high", "requires_executor": False,
            },
        ]
        adjustments.append("response calibrated to quarantine the high-confidence malicious internal source")
    elif internal_target:
        if web_scan_evidence:
            calibrated["final_verdict"] = "suspicious"
            calibrated["severity"] = "medium"
            calibrated["confidence"] = "high"
            adjustments.append("HTTP scanning destination classified as the suspicious victim-side incident")
        calibrated["should_trigger_response"] = False
        calibrated["recommended_response_type"] = "report_only"
        calibrated["should_notify_analyst"] = True
        calibrated["notification_required"] = True
        calibrated["response_actions"] = [
            {
                "action_type": "report_only", "target_type": "report",
                "target_value": "incident_report",
                "reason": "This node is the destination/victim side of the suspicious activity; do not contain it.",
                "urgency": "medium", "requires_executor": False,
            },
            {
                "action_type": "notify_analyst", "target_type": "analyst",
                "target_value": "soc_analyst",
                "reason": "Notify an analyst to review the target host and the source-side incident.",
                "urgency": "medium", "requires_executor": False,
            },
        ]
        adjustments.append("response calibrated to analyst review for the destination/victim host")
    elif calibrated.get("final_verdict") in {"benign", "likely_benign"}:
        calibrated["should_trigger_response"] = False
        calibrated["recommended_response_type"] = "report_only"
        if calibrated.get("severity") in {"informational", "low"}:
            calibrated["should_notify_analyst"] = False
            calibrated["notification_required"] = False
        calibrated["response_actions"] = [{
            "action_type": "report_only", "target_type": "report", "target_value": "incident_report",
            "reason": "Benign or likely benign activity requires no automated containment.",
            "urgency": "low", "requires_executor": False,
        }]
        adjustments.append("response calibrated to report-only for benign activity")
    elif calibrated.get("recommended_response_type") in {"none", "monitor", "investigate", "report_only", "unknown"}:
        # A passive recommendation must never carry an active response flag or
        # stale containment action supplied by the model.
        calibrated["should_trigger_response"] = False
        calibrated["response_actions"] = build_default_response_actions(
            calibrated.get("recommended_response_type", "report_only"),
            bool(calibrated.get("should_notify_analyst")),
            False,
            alert,
            calibrated.get("severity", "unknown"),
        )
        adjustments.append("passive response recommendation aligned with trigger_response=false")

    calibrated["evidence_supporting_suspicion"] = list(dict.fromkeys(
        ensure_string_list(calibrated.get("evidence_supporting_suspicion")) + evidence["strong_indicators"]
    ))
    calibrated["evidence_supporting_benign"] = list(dict.fromkeys(
        ensure_string_list(calibrated.get("evidence_supporting_benign")) + evidence["benign_indicators"]
    ))
    evidence["adjustments"] = list(dict.fromkeys(adjustments))
    calibrated["calibration"] = evidence

    # Re-normalize actions and notification flags after calibration adjustments.
    return normalize_decision(calibrated, alert, baseline_finding, knowledge_finding, related_history)


# ==========================
# MOCK / RULE-BASED FALLBACK
# ==========================

def extract_analysis(finding: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not finding:
        return {}
    analysis = finding.get("analysis", {})
    return analysis if isinstance(analysis, dict) else {}


def mock_decision(
    alert: Dict[str, Any],
    baseline_finding: Optional[Dict[str, Any]],
    knowledge_finding: Optional[Dict[str, Any]],
    related_history: List[Dict[str, Any]],
) -> Dict[str, Any]:
    alert_id = alert.get("alert_id")
    node = alert.get("node")
    baseline_analysis = extract_analysis(baseline_finding)
    knowledge_analysis = extract_analysis(knowledge_finding)

    baseline_unusual = baseline_analysis.get("is_behavior_unusual_for_this_device") is True
    baseline_confidence = str(baseline_analysis.get("baseline_confidence", "unknown")).lower()
    knowledge_level = str(knowledge_analysis.get("general_suspicion_level", "unknown")).lower()

    suspicion_evidence = []
    benign_evidence = []
    uncertainties = []
    unsupported_requests: List[str] = []

    if baseline_unusual:
        suspicion_evidence.append("Baseline Agent found the behavior unusual for this device.")
    elif baseline_analysis:
        benign_evidence.append("Baseline Agent did not find the behavior clearly unusual for this device.")
    else:
        uncertainties.append("Baseline Agent result is missing.")

    if knowledge_level in {"medium", "high", "critical"}:
        suspicion_evidence.append(f"Knowledge Agent gave a {knowledge_level} general suspicion level.")
    elif knowledge_level in {"low", "informational"}:
        benign_evidence.append(f"Knowledge Agent gave a {knowledge_level} general suspicion level.")
    else:
        uncertainties.append("Knowledge Agent suspicion level is missing or unknown.")

    if related_history:
        suspicion_evidence.append(f"There are {len(related_history)} related previous alert(s) in the selected history window.")
    else:
        benign_evidence.append("No related previous alerts were found in the selected history window.")

    benign_evidence.extend(ensure_string_list(knowledge_analysis.get("benign_explanations", []))[:3])
    suspicion_evidence.extend(ensure_string_list(knowledge_analysis.get("suspicious_indicators", []))[:3])

    response_actions: List[Dict[str, Any]] = []

    if knowledge_level in {"high", "critical"} and baseline_unusual:
        final_verdict = "likely_malicious"
        severity = "high"
        confidence = "high" if baseline_confidence == "high" else "medium"
        should_notify = True
        should_trigger_response = True
        response_type = "quarantine_host"
        response_actions.append(
            {
                "action_type": "quarantine_host",
                "target_type": "host_ip",
                "target_value": str(node or ""),
                "reason": "Both baseline and knowledge evidence indicate strong suspicious activity.",
                "urgency": "high",
                "requires_executor": True,
            }
        )
    elif knowledge_level in {"medium", "high", "critical"} and baseline_unusual:
        final_verdict = "suspicious"
        severity = "medium"
        confidence = "medium"
        should_notify = True
        should_trigger_response = False
        response_type = "report_only"
        response_actions.append(
            {
                "action_type": "report_only",
                "target_type": "report",
                "target_value": "incident_report",
                "reason": "Suspicious activity requires analyst review, but evidence is not strong enough for automatic containment.",
                "urgency": "medium",
                "requires_executor": False,
            }
        )
        response_actions.append(
            {
                "action_type": "notify_analyst",
                "target_type": "analyst",
                "target_value": "soc_analyst",
                "reason": "Medium severity suspicious activity should be reviewed by an analyst.",
                "urgency": "medium",
                "requires_executor": False,
            }
        )
    elif baseline_unusual or related_history:
        final_verdict = "suspicious"
        severity = "low"
        confidence = "medium" if baseline_confidence in {"medium", "high"} else "low"
        should_notify = True
        should_trigger_response = False
        response_type = "report_only"
        response_actions.append(
            {
                "action_type": "report_only",
                "target_type": "report",
                "target_value": "incident_report",
                "reason": "The behavior is unusual or repeated, but containment evidence is weak.",
                "urgency": "low",
                "requires_executor": False,
            }
        )
        response_actions.append(
            {
                "action_type": "notify_analyst",
                "target_type": "analyst",
                "target_value": "soc_analyst",
                "reason": "Low severity suspicious behavior should be reviewed if it repeats or continues.",
                "urgency": "low",
                "requires_executor": False,
            }
        )
    elif knowledge_level == "low" and not baseline_unusual:
        final_verdict = "likely_benign"
        severity = "low"
        confidence = "medium"
        should_notify = False
        should_trigger_response = False
        response_type = "none"
        response_actions.append(
            {
                "action_type": "no_action",
                "target_type": "none",
                "target_value": "",
                "reason": "The alert appears likely benign and does not require response action.",
                "urgency": "low",
                "requires_executor": False,
            }
        )
    else:
        final_verdict = "unknown"
        severity = "unknown"
        confidence = "low"
        should_notify = True
        should_trigger_response = False
        response_type = "report_only"
        response_actions.append(
            {
                "action_type": "notify_analyst",
                "target_type": "analyst",
                "target_value": "soc_analyst",
                "reason": "Decision confidence is low and analyst review is needed.",
                "urgency": "low",
                "requires_executor": False,
            }
        )

    notification_required = should_notify or response_actions_need_notification(response_actions)

    return {
        "agent": "decision_llm",
        "node": node,
        "alert_id": alert_id,
        "final_verdict": final_verdict,
        "severity": severity,
        "confidence": confidence,
        "should_notify_analyst": notification_required,
        "should_trigger_response": should_trigger_response,
        "recommended_response_type": response_type,
        "report_required": True,
        "notification_required": notification_required,
        "response_actions": response_actions,
        "unsupported_response_requests": unsupported_requests,
        "baseline_summary": baseline_analysis.get("baseline_based_assessment", "Baseline Agent result was unavailable."),
        "knowledge_summary": knowledge_analysis.get("knowledge_based_assessment", "Knowledge Agent result was unavailable."),
        "history_summary": f"Found {len(related_history)} related previous alert(s) in the selected history window.",
        "evidence_supporting_suspicion": suspicion_evidence,
        "evidence_supporting_benign": benign_evidence,
        "key_uncertainties": uncertainties,
        "final_reasoning_summary": (
            "The decision combines the detector alert with baseline deviation, general cyber interpretation, "
            "and related alert history. Automated containment is recommended only when evidence is strong."
        ),
        "recommended_next_steps": [
            "Review the process or application responsible for the network activity when endpoint data is available.",
            "Compare with endpoint/process logs if available.",
            "Continue monitoring for repeated alerts involving the same node or triggers.",
        ],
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
    baseline_finding: Optional[Dict[str, Any]],
    knowledge_finding: Optional[Dict[str, Any]],
    related_history: List[Dict[str, Any]],
    config: Dict[str, Any],
) -> Dict[str, Any]:
    reduced_alert = reduce_alert_for_llm(alert)
    reduced_baseline_finding = reduce_agent_finding_for_llm(baseline_finding)
    reduced_knowledge_finding = reduce_agent_finding_for_llm(knowledge_finding)
    reduced_history = [reduce_history_record_for_llm(record) for record in related_history]

    started_at = now_utc()
    provider = config["llm_provider"]
    model = config.get("llm_model") or "mock"

    if provider == "mock":
        decision = mock_decision(reduced_alert, reduced_baseline_finding, reduced_knowledge_finding, reduced_history)
        source = "mock_rule_based"
        error = None
    else:
        messages = build_messages(reduced_alert, reduced_baseline_finding, reduced_knowledge_finding, reduced_history)
        try:
            llm_text = call_llm(messages, config)
            parsed = extract_json_object(llm_text)
            decision = normalize_decision(parsed, reduced_alert, reduced_baseline_finding, reduced_knowledge_finding, reduced_history)
            source = provider
            error = None
        except Exception as exc:  # Keep pipeline alive and store what went wrong.
            error = str(exc)
            if config.get("fallback_to_mock_on_error", True):
                decision = mock_decision(reduced_alert, reduced_baseline_finding, reduced_knowledge_finding, reduced_history)
                source = "mock_rule_based_after_llm_error"
            else:
                decision = normalize_decision(
                    {
                        "final_verdict": "unknown",
                        "severity": "unknown",
                        "confidence": "low",
                        "should_notify_analyst": True,
                        "should_trigger_response": False,
                        "recommended_response_type": "investigate",
                        "key_uncertainties": ["Decision LLM analysis failed and fallback was disabled."],
                        "final_reasoning_summary": "Decision LLM analysis failed.",
                        "recommended_next_steps": ["Fix LLM configuration and rerun decision_llm_agent.py."],
                    },
                    reduced_alert,
                    reduced_baseline_finding,
                    reduced_knowledge_finding,
                    reduced_history,
                )
                source = "llm_error_no_fallback"

    # Apply the same general, explainable guardrails to live LLM output and the
    # deterministic fallback. This avoids exact IP/domain and fixture overfitting.
    decision = normalize_decision(
        decision, reduced_alert, reduced_baseline_finding, reduced_knowledge_finding, reduced_history
    )
    decision = apply_decision_calibration(
        decision, reduced_alert, reduced_baseline_finding, reduced_knowledge_finding, reduced_history
    )

    return {
        "type": "decision_llm_finding",
        "created_at": now_utc(),
        "started_at": started_at,
        "input_alert_id": reduced_alert.get("alert_id"),
        "node": reduced_alert.get("node"),
        "llm_provider": provider,
        "llm_model": model,
        "analysis_source": source,
        "llm_error": error,
        "baseline_finding_available": reduced_baseline_finding is not None,
        "knowledge_finding_available": reduced_knowledge_finding is not None,
        "related_history_count": len(reduced_history),
        "decision": decision,
    }


def main() -> None:
    config = load_config()

    print("[+] Starting Decision LLM Agent")
    print(f"[+] Project folder: {PROJECT_DIR}")
    print("[+] Reading alerts and agent findings from SQLite")
    print("[+] Reading related alert history from SQLite")
    print(f"[+] Compatibility JSONL export: {OUTPUT_FILE}")
    print(f"[+] LLM provider: {config['llm_provider']}")
    print(f"[+] LLM model: {config.get('llm_model') or 'mock'}")
    print()

    init_db()
    connection = connect_db()
    pending_inputs, alerts_read, skipped_existing = load_pending_decision_inputs(
        connection,
        config["max_alerts_to_analyze"],
    )
    alert_history = load_database_alert_history(connection)

    inserted_results = []
    skipped_missing_findings = 0
    alerts_analyzed = 0

    for index, decision_input in enumerate(pending_inputs, start=1):
        alert = decision_input["alert"]
        alert_id = alert.get("alert_id")
        node = alert.get("node")

        baseline_finding = decision_input["baseline_finding"]
        knowledge_finding = decision_input["knowledge_finding"]

        if baseline_finding is None or knowledge_finding is None:
            missing = []
            if baseline_finding is None:
                missing.append("baseline finding")
            if knowledge_finding is None:
                missing.append("knowledge finding")
            print(f"[!] Skipping {alert_id}: missing {' and '.join(missing)}")
            skipped_missing_findings += 1
            continue

        related_history = filter_related_history(
            alert_history,
            alert,
            hours=config["alert_history_hours"],
            max_records=config["max_related_history_records"],
        )

        print(f"[+] Deciding alert {index}/{len(pending_inputs)}: {alert_id} | node={node}")
        print(f"    baseline_finding_available={baseline_finding is not None}")
        print(f"    knowledge_finding_available={knowledge_finding is not None}")
        print(f"    related_history_count={len(related_history)}")

        result = analyze_one_alert(alert, baseline_finding, knowledge_finding, related_history, config)
        alerts_analyzed += 1
        decision = result.get("decision", {})
        with connection:
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO decision_findings (
                    alert_id, node, final_verdict, severity, confidence,
                    decision_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    node,
                    decision.get("final_verdict"),
                    decision.get("severity"),
                    decision.get("confidence"),
                    json_dumps(result),
                    result.get("created_at") or utc_now_iso(),
                ),
            )
        if cursor.rowcount == 1:
            inserted_results.append(result)
            # Make the calibrated source decision available to a same-window
            # destination mirror processed later in this run.
            for history_record in alert_history:
                if history_record.get("alert_id") == alert_id:
                    history_record["peer_decision"] = decision
                    break

        # Small delay to be gentle with remote APIs.
        if config["llm_provider"] != "mock":
            time.sleep(0.2)

    export_written = False
    if inserted_results:
        if config["overwrite_output_file"]:
            export_records = load_all_database_decisions(connection)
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
    print("[+] Decision LLM analysis finished")
    print(f"[+] Alerts read: {alerts_read}")
    print(f"[+] Alerts skipped because decision already exists: {skipped_existing}")
    print(f"[+] Alerts skipped because baseline/knowledge finding missing: {skipped_missing_findings}")
    print(f"[+] Alerts analyzed: {alerts_analyzed}")
    print(f"[+] Decisions inserted into SQLite: {len(inserted_results)}")
    if export_written:
        print(f"[+] JSONL export written to: {OUTPUT_FILE}")
    else:
        print("[+] No new JSONL export records were needed")


if __name__ == "__main__":
    main()
