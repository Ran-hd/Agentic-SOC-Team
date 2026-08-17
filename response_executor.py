"""
Executor Agent for an Agentic SOC project.

What it does:
- Reads final decisions from SQLite
- Executes only supported response actions using deterministic code
- Supports dry_run so actions can be simulated safely
- Writes response action records to SQLite
- Keeps response_actions.jsonl as a compatibility export

Important:
- This script is NOT an LLM.
- It does not decide whether an incident is malicious.
- It only follows the structured recommendation produced by decision_llm_agent.py.
- The later Report Writer LLM Agent can use the SQLite results to write SOC reports
  and notification messages.

Supported actions:
- no_action
- report_only
- notify_analyst
- block_ip
- unblock_ip
- quarantine_host
- block_domain
- unsupported_action

OPNsense design:
- Create aliases manually in OPNsense first, for example:
  AI_SOC_BLOCKLIST
  AI_SOC_QUARANTINE
  AI_SOC_DOMAIN_BLOCKLIST
- Create firewall/DNS rules manually that use those aliases.
- This executor only adds/removes entries from aliases.
"""

import base64
import ipaddress
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from soc_db import connect_db, init_db, json_dumps, json_loads, utc_now_iso


# ==========================
# PATH CONFIGURATION
# ==========================

PROJECT_DIR = Path(__file__).resolve().parent

OUTPUT_FILE = PROJECT_DIR / "response_actions.jsonl"
CONFIG_FILE = PROJECT_DIR / "executor_config.json"


# ==========================
# DEFAULT CONFIGURATION
# ==========================

DEFAULT_CONFIG = {
    # True = simulate actions only.
    # False = call the configured firewall/DNS APIs.
    "dry_run": True,

    # Recommended FYP demo backend. It is local and never touches a real firewall.
    "enable_simulated_firewall": False,
    "simulated_firewall_base_url": "http://127.0.0.1:5055",
    "simulated_firewall_timeout_seconds": 5,

    # opnsense is the only real action backend implemented right now.
    # dry_run works even if OPNsense is not configured.
    "target_firewall": "opnsense",

    # OPNsense API settings.
    # Example base URL: https://192.168.1.1
    "opnsense_base_url": "",
    "opnsense_api_key": "",
    "opnsense_api_secret": "",
    "opnsense_verify_ssl": False,

    # OPNsense aliases that must already exist.
    "ip_block_alias": "AI_SOC_BLOCKLIST",
    "quarantine_alias": "AI_SOC_QUARANTINE",
    "domain_block_alias": "AI_SOC_DOMAIN_BLOCKLIST",

    # Processing limits.
    "max_decisions_to_process": 50,
    "overwrite_output_file": True,

    # Small delay between real API calls.
    "api_call_delay_seconds": 0.2,
}


SUPPORTED_ACTIONS = {
    "no_action",
    "report_only",
    "notify_analyst",
    "block_ip",
    "unblock_ip",
    "quarantine_host",
    "block_domain",
    "unsupported_action",
}

EXECUTABLE_ACTIONS = {
    "block_ip",
    "unblock_ip",
    "quarantine_host",
    "block_domain",
}

ACTIONS_THAT_REQUIRE_NOTIFICATION = {
    "block_ip",
    "unblock_ip",
    "quarantine_host",
    "block_domain",
    "unsupported_action",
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

    return {
        "dry_run": env_bool_or_config(merged, "EXECUTOR_DRY_RUN", "dry_run", DEFAULT_CONFIG["dry_run"]),
        "enable_simulated_firewall": env_bool_or_config(
            merged, "ENABLE_SIMULATED_FIREWALL", "enable_simulated_firewall",
            DEFAULT_CONFIG["enable_simulated_firewall"],
        ),
        "simulated_firewall_base_url": env_or_config(
            merged, "SIMULATED_FIREWALL_BASE_URL", "simulated_firewall_base_url",
            DEFAULT_CONFIG["simulated_firewall_base_url"],
        ),
        "simulated_firewall_timeout_seconds": env_int_or_config(
            merged, "SIMULATED_FIREWALL_TIMEOUT_SECONDS", "simulated_firewall_timeout_seconds",
            DEFAULT_CONFIG["simulated_firewall_timeout_seconds"],
        ),
        "target_firewall": str(env_or_config(merged, "EXECUTOR_TARGET_FIREWALL", "target_firewall", DEFAULT_CONFIG["target_firewall"])).lower(),

        "opnsense_base_url": env_or_config(merged, "OPNSENSE_BASE_URL", "opnsense_base_url", DEFAULT_CONFIG["opnsense_base_url"]),
        "opnsense_api_key": env_or_config(merged, "OPNSENSE_API_KEY", "opnsense_api_key", DEFAULT_CONFIG["opnsense_api_key"]),
        "opnsense_api_secret": env_or_config(merged, "OPNSENSE_API_SECRET", "opnsense_api_secret", DEFAULT_CONFIG["opnsense_api_secret"]),
        "opnsense_verify_ssl": env_bool_or_config(merged, "OPNSENSE_VERIFY_SSL", "opnsense_verify_ssl", DEFAULT_CONFIG["opnsense_verify_ssl"]),

        "ip_block_alias": env_or_config(merged, "AI_SOC_IP_BLOCK_ALIAS", "ip_block_alias", DEFAULT_CONFIG["ip_block_alias"]),
        "quarantine_alias": env_or_config(merged, "AI_SOC_QUARANTINE_ALIAS", "quarantine_alias", DEFAULT_CONFIG["quarantine_alias"]),
        "domain_block_alias": env_or_config(merged, "AI_SOC_DOMAIN_BLOCK_ALIAS", "domain_block_alias", DEFAULT_CONFIG["domain_block_alias"]),

        "max_decisions_to_process": env_int_or_config(merged, "MAX_DECISIONS_TO_PROCESS", "max_decisions_to_process", DEFAULT_CONFIG["max_decisions_to_process"]),
        "overwrite_output_file": env_bool_or_config(merged, "OVERWRITE_RESPONSE_ACTIONS_OUTPUT", "overwrite_output_file", DEFAULT_CONFIG["overwrite_output_file"]),
        "api_call_delay_seconds": env_float_or_config(merged, "EXECUTOR_API_CALL_DELAY_SECONDS", "api_call_delay_seconds", DEFAULT_CONFIG["api_call_delay_seconds"]),
    }


def stable_slug(value: Any) -> str:
    text = str(value or "unknown")
    text = text.replace(":", "-").replace("/", "-").replace("\\", "-")
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", text)[:160]


# ==========================
# SQLITE INPUT LOADING
# ==========================

def load_pending_decisions(
    connection: Any,
    limit: int,
) -> Tuple[List[Dict[str, Any]], int, int]:
    rows = connection.execute(
        """
        SELECT
            decision_findings.decision_json,
            EXISTS (
                SELECT 1
                FROM response_actions
                WHERE response_actions.alert_id = decision_findings.alert_id
            ) AS actions_already_exist
        FROM decision_findings
        ORDER BY decision_findings.created_at, decision_findings.alert_id
        """
    ).fetchall()

    pending_decisions = []
    skipped_existing = 0
    for row in rows:
        if row["actions_already_exist"]:
            skipped_existing += 1
            continue

        decision_record = json_loads(row["decision_json"])
        if not isinstance(decision_record, dict):
            print("[!] Skipped decision with invalid decision_json in SQLite")
            continue
        if not isinstance(decision_record.get("decision"), dict):
            print("[!] Skipped SQLite decision without a valid decision object")
            continue

        if limit <= 0 or len(pending_decisions) < limit:
            pending_decisions.append(decision_record)

    return pending_decisions, len(rows), skipped_existing


def load_all_database_action_results(connection: Any) -> List[Dict[str, Any]]:
    results = []
    rows = connection.execute(
        "SELECT result_json FROM response_actions ORDER BY id"
    ).fetchall()
    for row in rows:
        result = json_loads(row["result_json"])
        if isinstance(result, dict):
            results.append(result)
    return results


def get_decision(record: Dict[str, Any]) -> Dict[str, Any]:
    decision = record.get("decision", {})
    return decision if isinstance(decision, dict) else {}


# ==========================
# ACTION NORMALIZATION
# ==========================

def normalize_action_type(value: Any) -> str:
    if not isinstance(value, str):
        return "unsupported_action"

    normalized = value.strip().lower()

    # Backward compatibility with older Decision Agent outputs.
    old_name_map = {
        "none": "no_action",
        "monitor": "report_only",
        "investigate": "notify_analyst",
        "isolate_host": "quarantine_host",
        "block_domain_or_ip": "unsupported_action",
        "disable_account": "unsupported_action",
        "unknown": "unsupported_action",
    }

    normalized = old_name_map.get(normalized, normalized)
    return normalized if normalized in SUPPORTED_ACTIONS else "unsupported_action"


def infer_actions_from_old_decision(decision_record: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Used only if the Decision Agent did not produce response_actions.
    Keeps the executor compatible with older decision output.
    """
    decision = get_decision(decision_record)
    alert_id = decision.get("alert_id") or decision_record.get("input_alert_id")
    node = decision.get("node") or decision_record.get("node")

    recommended_type = normalize_action_type(decision.get("recommended_response_type"))

    if recommended_type == "no_action":
        if decision.get("report_required", True):
            recommended_type = "report_only"

    if recommended_type == "quarantine_host":
        return [{
            "action_type": "quarantine_host",
            "target_type": "host_ip",
            "target_value": node,
            "reason": decision.get("final_reasoning_summary", "Decision Agent recommended host quarantine."),
            "urgency": decision.get("severity", "medium"),
            "requires_executor": True,
        }]

    if recommended_type in {"report_only", "notify_analyst", "no_action", "unsupported_action"}:
        return [{
            "action_type": recommended_type,
            "target_type": "incident" if recommended_type != "report_only" else "report",
            "target_value": alert_id,
            "reason": decision.get("final_reasoning_summary", ""),
            "urgency": decision.get("severity", "low"),
            "requires_executor": recommended_type in EXECUTABLE_ACTIONS,
        }]

    return [{
        "action_type": "unsupported_action",
        "target_type": "unknown",
        "target_value": "",
        "reason": f"Decision recommended {decision.get('recommended_response_type')}, but no structured response_actions were provided.",
        "urgency": decision.get("severity", "unknown"),
        "requires_executor": False,
    }]


def get_response_actions(decision_record: Dict[str, Any]) -> List[Dict[str, Any]]:
    decision = get_decision(decision_record)
    raw_actions = decision.get("response_actions")

    if not isinstance(raw_actions, list) or not raw_actions:
        return infer_actions_from_old_decision(decision_record)

    normalized_actions = []

    for raw_action in raw_actions:
        if not isinstance(raw_action, dict):
            continue

        action_type = normalize_action_type(raw_action.get("action_type"))
        normalized_actions.append({
            "action_type": action_type,
            "target_type": str(raw_action.get("target_type", "unknown")),
            "target_value": str(raw_action.get("target_value", "")),
            "reason": str(raw_action.get("reason", "")),
            "urgency": str(raw_action.get("urgency", decision.get("severity", "unknown"))).lower(),
            "requires_executor": bool(raw_action.get("requires_executor", action_type in EXECUTABLE_ACTIONS)),
        })

    if not normalized_actions:
        return infer_actions_from_old_decision(decision_record)

    return normalized_actions


# ==========================
# TARGET VALIDATION
# ==========================

DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}\.?$"
)


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def is_valid_domain(value: str) -> bool:
    candidate = value.strip().rstrip(".")
    if not candidate:
        return False
    if "/" in candidate or "\\" in candidate or " " in candidate:
        return False
    return bool(DOMAIN_PATTERN.match(candidate))


def validate_action_target(action: Dict[str, Any]) -> Tuple[bool, str]:
    action_type = action.get("action_type")
    target_value = str(action.get("target_value", "")).strip()

    if action_type in {"no_action", "report_only", "notify_analyst", "unsupported_action"}:
        return True, "No executable target validation required."

    if action_type in {"block_ip", "unblock_ip", "quarantine_host"}:
        if is_valid_ip(target_value):
            return True, "Valid IP target."
        return False, f"Invalid IP target for {action_type}: {target_value!r}"

    if action_type == "block_domain":
        if is_valid_domain(target_value):
            return True, "Valid domain target."
        return False, f"Invalid domain target for block_domain: {target_value!r}"

    return False, f"Unsupported action type: {action_type}"


# ==========================
# OPNsense API CLIENT
# ==========================

def build_basic_auth_header(api_key: str, api_secret: str) -> str:
    token = f"{api_key}:{api_secret}".encode("utf-8")
    return "Basic " + base64.b64encode(token).decode("ascii")


def opnsense_post_json(config: Dict[str, Any], path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    base_url = str(config.get("opnsense_base_url") or "").rstrip("/")
    api_key = str(config.get("opnsense_api_key") or "")
    api_secret = str(config.get("opnsense_api_secret") or "")

    if not base_url:
        raise ValueError("opnsense_base_url is required when dry_run is false.")
    if not api_key or not api_secret:
        raise ValueError("opnsense_api_key and opnsense_api_secret are required when dry_run is false.")

    url = f"{base_url}{path}"
    data = json.dumps(payload).encode("utf-8")

    headers = {
        "Content-Type": "application/json",
        "Authorization": build_basic_auth_header(api_key, api_secret),
    }

    request = urllib.request.Request(url=url, data=data, headers=headers, method="POST")

    context = None
    if not bool(config.get("opnsense_verify_ssl")):
        context = ssl._create_unverified_context()

    try:
        with urllib.request.urlopen(request, timeout=30, context=context) as response:
            response_text = response.read().decode("utf-8", errors="replace")
            if not response_text.strip():
                return {"status": "empty_response"}
            try:
                return json.loads(response_text)
            except json.JSONDecodeError:
                return {"raw_response": response_text}
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {error.code} from OPNsense: {body[:1000]}") from error
    except urllib.error.URLError as error:
        raise RuntimeError(f"Could not connect to OPNsense: {error}") from error


def opnsense_alias_action(config: Dict[str, Any], operation: str, alias_name: str, value: str) -> Dict[str, Any]:
    """
    Uses OPNsense alias_util:
    - POST /api/firewall/alias_util/add/{alias}
    - POST /api/firewall/alias_util/delete/{alias}
    payload: {"address": "..."}
    """
    if operation not in {"add", "delete"}:
        raise ValueError(f"Unsupported OPNsense alias operation: {operation}")

    encoded_alias = urllib.parse.quote(alias_name, safe="")
    path = f"/api/firewall/alias_util/{operation}/{encoded_alias}"
    payload = {"address": value}

    return opnsense_post_json(config, path, payload)


def simulated_firewall_post_json(config: Dict[str, Any], path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    base_url = str(config.get("simulated_firewall_base_url") or "").rstrip("/")
    if not base_url:
        raise ValueError("simulated_firewall_base_url is required when the simulator is enabled.")
    url = f"{base_url}{path}"
    request = urllib.request.Request(
        url=url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    timeout = max(1, int(config.get("simulated_firewall_timeout_seconds", 5)))
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
            return json.loads(body) if body.strip() else {"status": "empty_response"}
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {error.code} from simulated firewall: {body[:1000]}") from error
    except urllib.error.URLError as error:
        raise RuntimeError(f"Could not connect to simulated firewall: {error}") from error


def simulated_firewall_action(
    config: Dict[str, Any], action_type: str, target_value: str, reason: str, alert_id: str,
) -> Dict[str, Any]:
    if action_type in {"block_ip", "quarantine_host"}:
        path = "/block-host"
    elif action_type == "unblock_ip":
        path = "/unblock-host"
    else:
        raise ValueError(f"Simulated firewall does not support {action_type!r}.")
    return simulated_firewall_post_json(
        config,
        path,
        {"ip": target_value, "reason": reason, "alert_id": alert_id},
    )


def simulated_firewall_reason(decision: Dict[str, Any], fallback: str) -> str:
    """Add demo-friendly scenario context without changing action selection."""
    calibration = decision.get("calibration", {})
    indicators = " ".join(calibration.get("strong_indicators", [])) if isinstance(calibration, dict) else ""
    indicator_text = indicators.lower()
    if "dns anomaly or tunneling" in indicator_text or "outbound transfer" in indicator_text:
        return f"DNS tunneling / suspected exfiltration — {fallback}"
    if "scanning or reconnaissance" in indicator_text or "http attack or probing" in indicator_text:
        return f"Automated web scanning / offensive tool signatures — {fallback}"
    return fallback


# ==========================
# ACTION EXECUTION
# ==========================

def alias_for_action(action_type: str, config: Dict[str, Any]) -> Optional[str]:
    if action_type == "block_ip":
        return str(config["ip_block_alias"])
    if action_type == "unblock_ip":
        return str(config["ip_block_alias"])
    if action_type == "quarantine_host":
        return str(config["quarantine_alias"])
    if action_type == "block_domain":
        return str(config["domain_block_alias"])
    return None


def operation_for_action(action_type: str) -> Optional[str]:
    if action_type in {"block_ip", "quarantine_host", "block_domain"}:
        return "add"
    if action_type == "unblock_ip":
        return "delete"
    return None


def build_rollback_action(action: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    action_type = action.get("action_type")
    target_type = action.get("target_type")
    target_value = action.get("target_value")

    if action_type == "block_ip":
        return {
            "action_type": "unblock_ip",
            "target_type": target_type,
            "target_value": target_value,
            "reason": "Rollback for block_ip.",
        }

    if action_type == "quarantine_host":
        return {
            "action_type": "unblock_ip",
            "target_type": target_type,
            "target_value": target_value,
            "reason": "Rollback by removing host from quarantine alias manually or through a future unquarantine action.",
        }

    if action_type == "block_domain":
        return {
            "action_type": "unblock_domain",
            "target_type": target_type,
            "target_value": target_value,
            "reason": "Rollback by removing domain from the DNS/domain block alias.",
        }

    return None


def should_notify(decision: Dict[str, Any], action: Dict[str, Any], status: str, executed: bool) -> bool:
    if bool(decision.get("notification_required")):
        return True
    if bool(decision.get("should_notify_analyst")):
        return True
    if action.get("action_type") in ACTIONS_THAT_REQUIRE_NOTIFICATION:
        return True
    if executed:
        return True
    if status in {"failed", "unsupported", "invalid_target"}:
        return True
    return False


def execute_action(
    decision_record: Dict[str, Any],
    action: Dict[str, Any],
    action_index: int,
    config: Dict[str, Any],
) -> Dict[str, Any]:
    decision = get_decision(decision_record)

    alert_id = decision.get("alert_id") or decision_record.get("input_alert_id")
    node = decision.get("node") or decision_record.get("node")
    action_type = normalize_action_type(action.get("action_type"))
    action["action_type"] = action_type

    action_id = f"response:{stable_slug(alert_id)}:{action_index}:{stable_slug(action_type)}"
    started_at = now_utc()

    base_result = {
        "type": "response_action",
        "created_at": None,
        "started_at": started_at,
        "action_id": action_id,
        "input_alert_id": alert_id,
        "node": node,
        "dry_run": config["dry_run"],
        "target_firewall": config["target_firewall"],
        "decision_summary": {
            "final_verdict": decision.get("final_verdict"),
            "severity": decision.get("severity"),
            "confidence": decision.get("confidence"),
            "should_notify_analyst": decision.get("should_notify_analyst"),
            "should_trigger_response": decision.get("should_trigger_response"),
            "recommended_response_type": decision.get("recommended_response_type"),
            "report_required": decision.get("report_required", True),
            "notification_required": decision.get("notification_required", False),
        },
        "requested_action": action,
        "status": "unknown",
        "executed": False,
        "report_required": bool(decision.get("report_required", True)),
        "notification_required": False,
        "target_system": "internal",
        "target_alias": None,
        "api_status": None,
        "api_response": None,
        "result_message": "",
        "executor_error": None,
        "rollback_available": False,
        "rollback_action": None,
    }

    if action_type == "unsupported_action":
        base_result.update({
            "created_at": now_utc(),
            "status": "unsupported",
            "notification_required": should_notify(decision, action, "unsupported", False),
            "result_message": action.get("reason") or "The requested response is outside the current executor capabilities.",
        })
        return base_result

    if action_type == "no_action":
        base_result.update({
            "created_at": now_utc(),
            "status": "skipped",
            "notification_required": should_notify(decision, action, "skipped", False),
            "result_message": "No response action was required.",
        })
        return base_result

    if action_type == "report_only":
        base_result.update({
            "created_at": now_utc(),
            "status": "report_requested",
            "notification_required": should_notify(decision, action, "report_requested", False),
            "result_message": "Report generation is required. The Report Writer Agent will generate the SOC report.",
        })
        return base_result

    if action_type == "notify_analyst":
        base_result.update({
            "created_at": now_utc(),
            "status": "notification_requested",
            "notification_required": True,
            "result_message": "Analyst notification is required. The Report Writer/notification component will create and send the message.",
        })
        return base_result

    valid, validation_message = validate_action_target(action)
    if not valid:
        base_result.update({
            "created_at": now_utc(),
            "status": "invalid_target",
            "notification_required": should_notify(decision, action, "invalid_target", False),
            "result_message": validation_message,
            "executor_error": validation_message,
        })
        return base_result

    if action_type not in EXECUTABLE_ACTIONS:
        base_result.update({
            "created_at": now_utc(),
            "status": "unsupported",
            "notification_required": should_notify(decision, action, "unsupported", False),
            "result_message": f"Action type {action_type!r} is not executable by this version of the executor.",
        })
        return base_result

    alias_name = alias_for_action(action_type, config)
    operation = operation_for_action(action_type)
    target_value = str(action.get("target_value", "")).strip()

    simulator_supported = action_type in {"block_ip", "unblock_ip", "quarantine_host"}
    use_simulator = bool(config.get("enable_simulated_firewall")) and simulator_supported
    base_result["target_system"] = "simulated_firewall" if use_simulator else config["target_firewall"]
    base_result["target_alias"] = alias_name
    base_result["rollback_action"] = build_rollback_action(action)
    base_result["rollback_available"] = base_result["rollback_action"] is not None

    if config["dry_run"]:
        target_description = (
            "the simulated firewall" if use_simulator
            else f"OPNsense alias {alias_name}"
        )
        base_result.update({
            "created_at": now_utc(),
            "status": "simulated",
            "executed": False,
            "notification_required": should_notify(decision, action, "simulated", False),
            "result_message": (
                f"DRY RUN: would {operation} {target_value} "
                f"{'to' if operation == 'add' else 'from'} {target_description}."
            ),
        })
        return base_result

    if bool(config.get("enable_simulated_firewall")) and not simulator_supported:
        message = f"Simulated firewall does not support action {action_type!r}."
        base_result.update({
            "created_at": now_utc(), "status": "unsupported", "api_status": "failed",
            "notification_required": should_notify(decision, action, "unsupported", False),
            "result_message": message, "executor_error": message,
        })
        return base_result

    if use_simulator:
        try:
            action_reason = simulated_firewall_reason(
                decision, str(action.get("reason") or "Cerberus response action")
            )
            api_response = simulated_firewall_action(
                config, action_type, target_value, action_reason,
                str(alert_id or ""),
            )
            base_result.update({
                "created_at": now_utc(), "status": "executed", "executed": True,
                "api_status": "success", "api_response": api_response,
                "notification_required": should_notify(decision, action, "executed", True),
                "result_message": f"Executed {action_type} for {target_value} using the simulated firewall.",
            })
        except Exception as exc:
            base_result.update({
                "created_at": now_utc(), "status": "failed", "executed": False,
                "api_status": "failed", "api_response": None,
                "notification_required": should_notify(decision, action, "failed", False),
                "executor_error": str(exc),
                "result_message": f"Failed to execute {action_type} using the simulated firewall: {exc}",
            })
        return base_result

    if config["target_firewall"] != "opnsense":
        message = f"Real execution is only implemented for target_firewall='opnsense', not {config['target_firewall']!r}."
        base_result.update({
            "created_at": now_utc(),
            "status": "unsupported",
            "notification_required": should_notify(decision, action, "unsupported", False),
            "result_message": message,
            "executor_error": message,
        })
        return base_result

    try:
        api_response = opnsense_alias_action(config, operation, alias_name, target_value)
        base_result.update({
            "created_at": now_utc(),
            "status": "executed",
            "executed": True,
            "api_status": "success",
            "notification_required": should_notify(decision, action, "executed", True),
            "api_response": api_response,
            "result_message": (
                f"Executed: {operation} {target_value} "
                f"{'to' if operation == 'add' else 'from'} OPNsense alias {alias_name}."
            ),
        })
    except Exception as exc:
        base_result.update({
            "created_at": now_utc(),
            "status": "failed",
            "executed": False,
            "api_status": "failed",
            "notification_required": should_notify(decision, action, "failed", False),
            "executor_error": str(exc),
            "result_message": f"Failed to execute {action_type}: {exc}",
        })

    return base_result


def execute_decision(decision_record: Dict[str, Any], config: Dict[str, Any]) -> List[Dict[str, Any]]:
    actions = get_response_actions(decision_record)

    results = []
    for index, action in enumerate(actions, start=1):
        result = execute_action(decision_record, action, index, config)
        results.append(result)

        if not config["dry_run"] and result.get("target_system") in {"opnsense", "simulated_firewall"}:
            time.sleep(config["api_call_delay_seconds"])

    return results


# ==========================
# MAIN
# ==========================

def main() -> None:
    config = load_config()

    print("[+] Starting Executor Agent")
    print(f"[+] Project folder: {PROJECT_DIR}")
    print("[+] Reading decisions from SQLite")
    print(f"[+] Compatibility JSONL export: {OUTPUT_FILE}")
    print(f"[+] Dry run: {config['dry_run']}")
    print(f"[+] Target firewall: {config['target_firewall']}")
    print(f"[+] Simulated firewall enabled: {config['enable_simulated_firewall']}")
    if config["enable_simulated_firewall"]:
        print(f"[+] Simulated firewall URL: {config['simulated_firewall_base_url']}")
    print()

    init_db()
    connection = connect_db()
    decisions, decisions_read, skipped_existing = load_pending_decisions(
        connection,
        config["max_decisions_to_process"],
    )

    inserted_results = []
    actions_requested = 0
    actions_executed = 0
    dry_run_actions = 0
    unsupported_actions = 0

    for decision_index, decision_record in enumerate(decisions, start=1):
        decision = get_decision(decision_record)
        alert_id = decision.get("alert_id") or decision_record.get("input_alert_id")
        node = decision.get("node") or decision_record.get("node")
        actions = get_response_actions(decision_record)

        print(f"[+] Processing decision {decision_index}/{len(decisions)}: {alert_id} | node={node}")
        print(f"    final_verdict={decision.get('final_verdict')} severity={decision.get('severity')} confidence={decision.get('confidence')}")
        print(f"    actions={[action.get('action_type') for action in actions]}")

        results = execute_decision(decision_record, config)
        actions_requested += len(results)

        with connection:
            for result in results:
                requested_action = result.get("requested_action", {})
                cursor = connection.execute(
                    """
                    INSERT INTO response_actions (
                        alert_id, action_type, target_type, target_value,
                        executed, dry_run, result_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        result.get("input_alert_id"),
                        requested_action.get("action_type"),
                        requested_action.get("target_type"),
                        requested_action.get("target_value"),
                        int(bool(result.get("executed"))),
                        int(bool(result.get("dry_run"))),
                        json_dumps(result),
                        result.get("created_at") or utc_now_iso(),
                    ),
                )
                if cursor.rowcount == 1:
                    inserted_results.append(result)
                    actions_executed += int(bool(result.get("executed")))
                    dry_run_actions += int(result.get("status") == "simulated")
                    unsupported_actions += int(
                        result.get("status") == "unsupported"
                        or requested_action.get("action_type") == "unsupported_action"
                    )

        for result in results:
            print(f"    - {result['requested_action']['action_type']}: {result['status']} | {result['result_message']}")

    export_written = False
    if inserted_results:
        if config["overwrite_output_file"]:
            export_records = load_all_database_action_results(connection)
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
    print("[+] Executor finished")
    print(f"[+] Decisions read: {decisions_read}")
    print(f"[+] Decisions skipped because actions already exist: {skipped_existing}")
    print(f"[+] Actions requested: {actions_requested}")
    print(f"[+] Actions executed: {actions_executed}")
    print(f"[+] Dry-run actions: {dry_run_actions}")
    print(f"[+] Unsupported actions: {unsupported_actions}")
    print(f"[+] Rows inserted into SQLite: {len(inserted_results)}")
    if export_written:
        print(f"[+] JSONL export written to: {OUTPUT_FILE}")
    else:
        print("[+] No new JSONL export records were needed")


if __name__ == "__main__":
    main()
