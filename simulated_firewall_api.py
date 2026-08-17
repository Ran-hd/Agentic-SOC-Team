"""Local demo-only firewall simulator for Cerberus.

This service persists a blocklist for demonstrations. It never invokes Windows
Firewall, iptables, OPNsense, or any other real firewall, and it does not
require elevated privileges.
"""

from __future__ import annotations

import ipaddress
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from flask import Flask, jsonify, request


PROJECT_DIR = Path(__file__).resolve().parent
STATE_FILE = PROJECT_DIR / "simulated_firewall_state.json"
ACTION_LOG_FILE = PROJECT_DIR / "simulated_firewall_actions.jsonl"
DEFAULT_PORT = 5055

app = Flask(__name__)
_state_lock = threading.Lock()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_state() -> Dict[str, Dict[str, Any]]:
    if not STATE_FILE.exists():
        return {}
    try:
        payload = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        hosts = payload.get("blocked_hosts", []) if isinstance(payload, dict) else []
        return {str(item["ip"]): item for item in hosts if isinstance(item, dict) and item.get("ip")}
    except (OSError, json.JSONDecodeError):
        return {}


def persist_state(hosts: Dict[str, Dict[str, Any]]) -> None:
    temporary = STATE_FILE.with_suffix(".json.tmp")
    temporary.write_text(
        json.dumps({"blocked_hosts": list(hosts.values())}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    temporary.replace(STATE_FILE)


def log_action(action: str, ip: str | None, alert_id: str, reason: str, result: Dict[str, Any]) -> None:
    entry = {
        "timestamp": utc_now(), "action": action, "ip": ip,
        "alert_id": alert_id, "reason": reason, "result": result,
    }
    with ACTION_LOG_FILE.open("a", encoding="utf-8") as action_log:
        action_log.write(json.dumps(entry, ensure_ascii=False) + "\n")


def log_demo_action(action: str, ip: str | None, alert_id: str, reason: str, result: str) -> None:
    """Print a concise, human-readable description of simulated containment."""
    print(f"\n[SIM FIREWALL] {action.upper()} REQUEST RECEIVED", flush=True)
    if ip:
        print(f"  IP: {ip}", flush=True)
    if action != "reset":
        print(f"  Alert: {alert_id or 'not provided'}", flush=True)
        print(f"  Reason: {reason}", flush=True)
    print(f"  Result: {result}", flush=True)
    if action == "block":
        print(f"  State: saved to {STATE_FILE.name}", flush=True)


def request_payload() -> Dict[str, Any]:
    payload = request.get_json(silent=True)
    return payload if isinstance(payload, dict) else {}


def validated_ip(payload: Dict[str, Any]):
    value = str(payload.get("ip") or "").strip()
    if not value:
        return None, (jsonify({"status": "error", "error": "ip is required"}), 400)
    try:
        return str(ipaddress.ip_address(value)), None
    except ValueError:
        return None, (jsonify({"status": "error", "error": "ip must be a valid IPv4 or IPv6 address"}), 400)


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "simulated_firewall", "mode": "demo"})


@app.get("/blocked-hosts")
def blocked_hosts():
    with _state_lock:
        hosts = load_state()
    return jsonify({"blocked_hosts": list(hosts.values())})


@app.post("/block-host")
def block_host():
    payload = request_payload()
    ip, error = validated_ip(payload)
    if error:
        return error
    reason = str(payload.get("reason") or "Cerberus response action")
    alert_id = str(payload.get("alert_id") or "")
    with _state_lock:
        hosts = load_state()
        already_blocked = ip in hosts
        hosts[ip] = {
            "ip": ip, "reason": reason, "source": "cerberus_executor",
            "created_at": hosts.get(ip, {}).get("created_at") or utc_now(), "alert_id": alert_id,
        }
        persist_state(hosts)
        result = {"status": "blocked", "ip": ip, "already_blocked": already_blocked}
        log_action("block_host", ip, alert_id, reason, result)
    log_demo_action(
        "block", ip, alert_id, reason,
        "ALREADY BLOCKED / UPDATED" if already_blocked else "BLOCKED",
    )
    return jsonify(result)


@app.post("/unblock-host")
def unblock_host():
    payload = request_payload()
    ip, error = validated_ip(payload)
    if error:
        return error
    reason = str(payload.get("reason") or "Manual unblock or demo reset")
    alert_id = str(payload.get("alert_id") or "")
    with _state_lock:
        hosts = load_state()
        was_blocked = ip in hosts
        hosts.pop(ip, None)
        persist_state(hosts)
        result = {"status": "unblocked", "ip": ip, "was_blocked": was_blocked}
        log_action("unblock_host", ip, alert_id, reason, result)
    log_demo_action(
        "unblock", ip, alert_id, reason,
        "UNBLOCKED" if was_blocked else "NOT PREVIOUSLY BLOCKED",
    )
    return jsonify(result)


@app.post("/reset")
def reset():
    with _state_lock:
        persist_state({})
        result = {"status": "reset", "blocked_hosts": []}
        log_action("reset", None, "", "Demo firewall reset", result)
    log_demo_action("reset", None, "", "Demo firewall reset", "all simulated blocked hosts cleared")
    return jsonify(result)


if __name__ == "__main__":
    try:
        port = int(os.getenv("SIMULATED_FIREWALL_PORT", str(DEFAULT_PORT)))
    except ValueError:
        port = DEFAULT_PORT
    print("=" * 60)
    print(" CERBERUS SIMULATED FIREWALL API - DEMO MODE")
    print(f" Running on: http://127.0.0.1:{port}")
    print(" This simulator does NOT modify the real OS firewall.")
    print(f" It only stores blocked hosts in {STATE_FILE.name}.")
    print("=" * 60)
    app.run(host="127.0.0.1", port=port, debug=False)
