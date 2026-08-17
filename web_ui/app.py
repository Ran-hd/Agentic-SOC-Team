from __future__ import annotations

import json
import html
import os
import re
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    send_from_directory,
    url_for,
)
from markupsafe import Markup

try:
    import markdown as markdown_package
except ImportError:  # Optional dependency; the safe fallback covers demo reports.
    markdown_package = None


WEB_DIR = Path(__file__).resolve().parent
PROJECT_DIR = WEB_DIR.parent
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

import soc_db  # noqa: E402


app = Flask(__name__)
app.secret_key = os.getenv("SOC_UI_SECRET_KEY", "local-agentic-soc-ui")

MANAGER_CONFIG = PROJECT_DIR / "manager_config.json"
RUN_LOG_FILE = PROJECT_DIR / "manager_runs.jsonl"
REPORTS_DIR = PROJECT_DIR / "reports"
NOTIFICATIONS_DIR = PROJECT_DIR / "notifications"
NETWORK_GRAPH_FILE = PROJECT_DIR / "network_graph.png"
ZEEK_DIR = PROJECT_DIR / "zeek_files"
LOGS_DIR = WEB_DIR / "logs"
UI_STATE_FILE = WEB_DIR / "ui_state.json"
DETECTOR_CONFIG = PROJECT_DIR / "detector_config.json"
SIMULATED_FIREWALL_ACTION_LOG = PROJECT_DIR / "simulated_firewall_actions.jsonl"

CONFIG_FILES = {
    "manager": MANAGER_CONFIG,
    "detector": DETECTOR_CONFIG,
    "llm": PROJECT_DIR / "llm_config.json",
    "executor": PROJECT_DIR / "executor_config.json",
    "report": PROJECT_DIR / "report_llm_config.json",
}

SCRIPT_ACTIONS = {
    "detector": [PROJECT_DIR / "graph_detector.py"],
    "baseline": [PROJECT_DIR / "baseline_builder.py"],
    "llm_agents": [
        PROJECT_DIR / "baseline_llm_agent.py",
        PROJECT_DIR / "knowledge_llm_agent.py",
        PROJECT_DIR / "decision_llm_agent.py",
    ],
    "executor": [PROJECT_DIR / "response_executor.py"],
    "report": [PROJECT_DIR / "report_llm_agent.py"],
    "analysis_cycle": [
        PROJECT_DIR / "graph_detector.py", PROJECT_DIR / "baseline_builder.py",
        PROJECT_DIR / "baseline_llm_agent.py", PROJECT_DIR / "knowledge_llm_agent.py",
        PROJECT_DIR / "decision_llm_agent.py", PROJECT_DIR / "response_executor.py",
        PROJECT_DIR / "report_llm_agent.py",
    ],
}

REQUIRED_ZEEK_LOGS = ["conn.log", "dns.log", "ssl.log", "http.log", "files.log"]
SECRET_KEYS = {"llm_api_key", "opnsense_api_key", "opnsense_api_secret", "smtp_password", "gmail_app_password"}
MASK = "********"

_manager_lock = threading.Lock()
_manager_process: Optional[subprocess.Popen] = None
_manager_log_handle: Optional[Any] = None
_manager_log_path: Optional[Path] = None
_jobs_lock = threading.Lock()
_jobs: Dict[str, Dict[str, Any]] = {}


def db_connection():
    return soc_db.connect_db()


def query_one(query: str, parameters: Iterable[Any] = ()) -> Optional[Dict[str, Any]]:
    connection = db_connection()
    try:
        row = connection.execute(query, tuple(parameters)).fetchone()
        return dict(row) if row is not None else None
    finally:
        connection.close()


def query_all(query: str, parameters: Iterable[Any] = ()) -> List[Dict[str, Any]]:
    connection = db_connection()
    try:
        return [dict(row) for row in connection.execute(query, tuple(parameters)).fetchall()]
    finally:
        connection.close()


def parse_json(value: Any, default: Any = None) -> Any:
    return soc_db.json_loads(value, default)


@app.template_filter("basename")
def basename_filter(value: Any) -> str:
    return Path(str(value or "").replace("\\", "/")).name


def render_markdown_safe(text: str) -> Markup:
    """Render report Markdown after escaping all embedded/raw HTML."""
    escaped = html.escape(text or "")
    if markdown_package is not None:
        rendered = markdown_package.markdown(
            escaped,
            extensions=["fenced_code", "tables", "sane_lists"],
        )
        return Markup(rendered)

    # Small dependency-free fallback: headings, lists, paragraphs, bold, and fences.
    def inline(value: str) -> str:
        value = re.sub(r"`([^`]+)`", r"<code>\1</code>", value)
        return re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", value)

    output: List[str] = []
    paragraph: List[str] = []
    list_open = False
    code_open = False

    def flush_paragraph() -> None:
        if paragraph:
            output.append(f"<p>{inline(' '.join(paragraph))}</p>")
            paragraph.clear()

    for line in escaped.splitlines():
        if line.strip().startswith("```"):
            flush_paragraph()
            if list_open:
                output.append("</ul>")
                list_open = False
            output.append("</code></pre>" if code_open else "<pre><code>")
            code_open = not code_open
            continue
        if code_open:
            output.append(line + "\n")
            continue
        heading = re.match(r"^(#{1,6})\s+(.+)$", line)
        bullet = re.match(r"^\s*[-*+]\s+(.+)$", line)
        if heading:
            flush_paragraph()
            if list_open:
                output.append("</ul>")
                list_open = False
            level = len(heading.group(1))
            output.append(f"<h{level}>{inline(heading.group(2))}</h{level}>")
        elif bullet:
            flush_paragraph()
            if not list_open:
                output.append("<ul>")
                list_open = True
            output.append(f"<li>{inline(bullet.group(1))}</li>")
        elif not line.strip():
            flush_paragraph()
            if list_open:
                output.append("</ul>")
                list_open = False
        else:
            if list_open:
                output.append("</ul>")
                list_open = False
            paragraph.append(line.strip())
    flush_paragraph()
    if list_open:
        output.append("</ul>")
    if code_open:
        output.append("</code></pre>")
    return Markup("\n".join(output))


def load_json_file(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def write_json_file(path: Path, data: Dict[str, Any]) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temporary.replace(path)


def form_bool(name: str) -> bool:
    return request.form.get(name) == "on"


def form_int(name: str, default: int) -> int:
    try:
        return int(request.form.get(name, default))
    except (TypeError, ValueError):
        return default


def form_float(name: str, default: float) -> float:
    try:
        return float(request.form.get(name, default))
    except (TypeError, ValueError):
        return default


def form_lines(name: str) -> List[str]:
    return [line.strip() for line in request.form.get(name, "").splitlines() if line.strip()]


def build_gui_config(tab: str, existing: Dict[str, Any]) -> Dict[str, Any]:
    data = dict(existing)
    if tab == "manager":
        data.update({
            "mode": request.form.get("mode", "live"),
            "analysis_interval_seconds": form_int("analysis_interval_seconds", 300),
            "run_first_analysis_immediately": form_bool("run_first_analysis_immediately"),
            "max_live_iterations": form_int("max_live_iterations", 0),
            "run_collector": form_bool("run_collector"),
            "collector_read_existing_logs": form_bool("collector_read_existing_logs"),
            "collector_warmup_seconds": form_int("collector_warmup_seconds", 10),
            "stop_collector_when_manager_stops": form_bool("stop_collector_when_manager_stops"),
            "run_detector": form_bool("run_detector"), "update_baseline": form_bool("update_baseline"),
            "run_baseline_llm": form_bool("run_baseline_llm"), "run_knowledge_llm": form_bool("run_knowledge_llm"),
            "run_decision_llm": form_bool("run_decision_llm"), "run_response_executor": form_bool("run_response_executor"),
            "run_report_llm": form_bool("run_report_llm"), "skip_ai_when_no_new_alerts": form_bool("skip_ai_when_no_new_alerts"),
            "stop_on_step_error": form_bool("stop_on_step_error"), "show_step_output": form_bool("show_step_output"),
            "python_executable": request.form.get("python_executable", "").strip(),
        })
    elif tab == "detector":
        size = max(1, form_int("window_size_seconds", 300))
        mode = request.form.get("window_mode", "non_overlapping")
        step = max(1, form_int("window_step_seconds", size))
        if mode == "non_overlapping" and not form_bool("override_window_step"):
            step = size
        data.update({"window_size_seconds": size, "window_mode": mode, "window_step_seconds": step,
                     "alert_history_hours": max(1, form_int("alert_history_hours", 24)),
                     "min_priority_score_to_alert": max(0, form_int("min_priority_score_to_alert", 3)),
                     "suppress_repeat_seconds": max(0, form_int("suppress_repeat_seconds", 3600)),
                     "local_dns_resolvers": form_lines("local_dns_resolvers"),
                     "infrastructure_nodes": form_lines("infrastructure_nodes")})
    elif tab == "llm":
        selected_provider = request.form.get("llm_provider", "mock")
        provider = "mock" if selected_provider == "mock" else "openai_compatible"
        data.update({"llm_provider": provider, "llm_connection_mode": selected_provider,
                     "llm_base_url": request.form.get("llm_base_url", "").strip(),
                     "llm_model": request.form.get("llm_model", "").strip(), "temperature": form_float("temperature", 0.1),
                     "llm_api_key": request.form.get("llm_api_key", "")})
    elif tab == "executor":
        data.update({"dry_run": form_bool("dry_run"),
                     "enable_simulated_firewall": form_bool("enable_simulated_firewall"),
                     "simulated_firewall_base_url": request.form.get("simulated_firewall_base_url", "http://127.0.0.1:5055").strip(),
                     "simulated_firewall_timeout_seconds": max(1, form_int("simulated_firewall_timeout_seconds", 5)),
                     "enable_opnsense": form_bool("enable_opnsense"),
                     "opnsense_base_url": request.form.get("opnsense_base_url", "").strip(),
                     "opnsense_api_key": request.form.get("opnsense_api_key", ""),
                     "opnsense_api_secret": request.form.get("opnsense_api_secret", ""),
                     "opnsense_verify_ssl": form_bool("verify_ssl"), "verify_ssl": form_bool("verify_ssl"),
                     "allow_block_ip": form_bool("allow_block_ip"), "allow_unblock_ip": form_bool("allow_unblock_ip"),
                     "allow_quarantine_host": form_bool("allow_quarantine_host"), "allow_block_domain": form_bool("allow_block_domain"),
                     "ip_block_alias": request.form.get("default_block_alias", "").strip(),
                     "quarantine_alias": request.form.get("quarantine_alias", "").strip()})
    elif tab == "report":
        mode = request.form.get("email_mode", "disabled")
        data.update({"force_regenerate_reports": form_bool("force_regenerate_reports"),
                     "reports_directory": request.form.get("reports_directory", "reports").strip(),
                     "notifications_directory": request.form.get("notifications_directory", "notifications").strip(),
                     "email_enabled": form_bool("email_enabled"), "send_email": form_bool("email_enabled"),
                     "email_mode": mode, "email_provider": mode,
                     "smtp_host": request.form.get("smtp_host", "").strip(), "smtp_port": form_int("smtp_port", 587),
                     "smtp_use_tls": form_bool("smtp_use_tls"), "smtp_username": request.form.get("smtp_username", "").strip(),
                     "smtp_password": request.form.get("smtp_password", ""), "sender_email": request.form.get("sender_email", "").strip(),
                     "recipient_email": request.form.get("recipient_email", "").strip(), "analyst_email": request.form.get("recipient_email", "").strip(),
                     "email_subject_prefix": request.form.get("email_subject_prefix", "[AI SOC]").strip(),
                     "gmail_email": request.form.get("sender_gmail", "").strip(),
                     "gmail_app_password": request.form.get("gmail_app_password", "")})
        if mode == "gmail_app_password":
            data.update({"smtp_host": "smtp.gmail.com", "smtp_port": 587, "smtp_use_tls": True})
    return preserve_hidden_secrets(data, existing)


def mask_secrets(value: Any, key: str = "") -> Any:
    if isinstance(value, dict):
        return {item_key: mask_secrets(item_value, item_key) for item_key, item_value in value.items()}
    if isinstance(value, list):
        return [mask_secrets(item) for item in value]
    if key.lower() in SECRET_KEYS or any(token in key.lower() for token in ("password", "secret", "api_key")):
        return MASK if value else ""
    return value


def preserve_hidden_secrets(new_value: Any, old_value: Any, key: str = "") -> Any:
    is_secret = key.lower() in SECRET_KEYS or any(token in key.lower() for token in ("password", "secret", "api_key"))
    if is_secret and (new_value == "" or new_value == MASK):
        return old_value
    if isinstance(new_value, dict):
        old_dict = old_value if isinstance(old_value, dict) else {}
        return {
            item_key: preserve_hidden_secrets(item_value, old_dict.get(item_key), item_key)
            for item_key, item_value in new_value.items()
        }
    if isinstance(new_value, list):
        return new_value
    return new_value


def python_command() -> str:
    configured = str(load_json_file(MANAGER_CONFIG).get("python_executable", "")).strip()
    return configured or sys.executable


def child_env() -> Dict[str, str]:
    environment = os.environ.copy()
    environment.setdefault("PYTHONUTF8", "1")
    environment.setdefault("PYTHONIOENCODING", "utf-8")
    return environment


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_log_path(action: str) -> Path:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    return LOGS_DIR / f"{action}_{stamp}.log"


def recent_logs(limit: int = 50) -> List[Dict[str, Any]]:
    if not LOGS_DIR.exists():
        return []
    rows = []
    for path in sorted(LOGS_DIR.glob("*.log"), key=lambda item: item.stat().st_mtime, reverse=True)[:limit]:
        content = path.read_text(encoding="utf-8", errors="replace")
        metadata = {}
        for line in content.splitlines():
            if ": " in line:
                key, value = line.split(": ", 1)
                if key in {"job", "started_at", "finished_at", "status", "return_code"}:
                    metadata[key] = value
        rows.append({"filename": path.name, "size": path.stat().st_size,
                     "job": metadata.get("job", path.stem.split("_20", 1)[0]),
                     "started_at": metadata.get("started_at", "—"),
                     "finished_at": metadata.get("finished_at", "—"),
                     "status": metadata.get("status", "running" if "finished_at" not in metadata else "finished"),
                     "modified": datetime.fromtimestamp(path.stat().st_mtime).isoformat(timespec="seconds")})
    return rows


def config_status() -> List[Dict[str, str]]:
    llm = load_json_file(CONFIG_FILES["llm"])
    provider = str(llm.get("llm_provider", "mock")).lower()
    connection_mode = str(llm.get("llm_connection_mode", "public_openai_compatible" if provider == "openai_compatible" else provider))
    llm_ok = provider == "mock" or bool(llm.get("llm_model") and llm.get("llm_base_url"))
    if connection_mode == "public_openai_compatible":
        llm_ok = llm_ok and bool(llm.get("llm_api_key"))
    report = load_json_file(CONFIG_FILES["report"])
    email_enabled = bool(report.get("email_enabled", report.get("send_email", False)))
    email_mode = str(report.get("email_mode", report.get("email_provider", "disabled")))
    report_ok = CONFIG_FILES["report"].exists()
    if email_enabled and email_mode == "gmail_app_password":
        report_ok = report_ok and all(report.get(key) for key in ("gmail_email", "gmail_app_password", "analyst_email"))
    elif email_enabled and email_mode == "custom_smtp":
        report_ok = report_ok and all(report.get(key) for key in ("smtp_host", "smtp_username", "smtp_password", "recipient_email"))
    checks = [
        ("Manager configuration", MANAGER_CONFIG.exists(), "manager_config.json"),
        ("Detector configuration", True, "Defaults available" if not DETECTOR_CONFIG.exists() else "detector_config.json"),
        ("LLM configuration", llm_ok, "Mock is ready or provider fields must be complete"),
        ("Executor configuration", CONFIG_FILES["executor"].exists(), "executor_config.json"),
        ("Report configuration", report_ok, "Complete, or disable email until sender/recipient credentials are ready"),
        ("Zeek log directory", ZEEK_DIR.exists(), str(ZEEK_DIR.name)),
    ]
    checks.extend((f"Zeek {name}", (ZEEK_DIR / name).exists(), name) for name in REQUIRED_ZEEK_LOGS)
    checks.append(("SQLite database", soc_db.DATABASE_FILE.exists(), "Can be initialized on UI startup"))
    rows = []
    for name, ok, detail in checks:
        state = "Ready" if ok else "Missing"
        if not ok and name == "LLM configuration" and CONFIG_FILES["llm"].exists():
            state = "Needs attention"
        if not ok and name == "Report configuration" and CONFIG_FILES["report"].exists():
            state = "Needs attention"
        rows.append({"name": name, "state": state, "detail": detail})
    return rows


def required_startup_issues() -> List[str]:
    required = {"Manager configuration", "LLM configuration", "Executor configuration", "Report configuration", "Zeek log directory"}
    return [item["name"] for item in config_status() if item["name"] in required and item["state"] != "Ready"]


def find_project_python_processes() -> List[Dict[str, Any]]:
    """Return this project's manager/collector Python processes on Windows."""
    if os.name != "nt":
        return []
    command = (
        "Get-CimInstance Win32_Process | "
        "Where-Object { $_.Name -match '^python(w)?(\\.exe)?$' } | "
        "Select-Object ProcessId,ParentProcessId,Name,CommandLine | ConvertTo-Json -Compress"
    )
    try:
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-Command", command],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if completed.returncode != 0 or not completed.stdout.strip():
            return []
        decoded = json.loads(completed.stdout)
        rows = decoded if isinstance(decoded, list) else [decoded]
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return []

    project_path = str(PROJECT_DIR.resolve()).lower().replace("/", "\\")
    matches = []
    for row in rows:
        command_line = str(row.get("CommandLine") or "")
        normalized = command_line.lower().replace("/", "\\")
        script = "soc_manager.py" if "soc_manager.py" in normalized else "collector.py" if "collector.py" in normalized else None
        if script and project_path in normalized:
            matches.append({
                "pid": int(row["ProcessId"]),
                "parent_pid": int(row.get("ParentProcessId") or 0),
                "name": str(row.get("Name") or "python"),
                "command_line": command_line,
                "script": script,
            })
    return matches


def find_orphan_collectors() -> List[Dict[str, Any]]:
    processes = find_project_python_processes()
    manager_pids = {row["pid"] for row in processes if row["script"] == "soc_manager.py"}
    return [
        row for row in processes
        if row["script"] == "collector.py" and row["parent_pid"] not in manager_pids
    ]


def stop_orphan_collectors() -> tuple[bool, str]:
    if os.name != "nt":
        return False, "Orphan collector cleanup is currently available on Windows only."
    orphans = find_orphan_collectors()
    if not orphans:
        return False, "No orphan collector processes detected."
    stopped = 0
    for process in orphans:
        completed = subprocess.run(
            ["taskkill", "/PID", str(process["pid"]), "/T", "/F"],
            capture_output=True,
            text=True,
        )
        if completed.returncode == 0:
            stopped += 1
    if stopped == len(orphans):
        return True, f"Stopped {stopped} orphan collector process{'es' if stopped != 1 else ''}."
    return False, f"Stopped {stopped} of {len(orphans)} orphan collector processes."


def manager_running() -> bool:
    global _manager_process
    with _manager_lock:
        if _manager_process is not None and _manager_process.poll() is not None:
            _manager_process = None
        return _manager_process is not None


def start_manager_process() -> tuple[bool, str]:
    global _manager_process, _manager_log_handle, _manager_log_path
    with _manager_lock:
        if _manager_process is not None and _manager_process.poll() is None:
            return False, "Manager is already running."
        issues = required_startup_issues()
        if issues:
            return False, "Configuration needs attention: " + ", ".join(issues)
        _manager_log_path = new_log_path("manager")
        _manager_log_handle = _manager_log_path.open("a", encoding="utf-8")
        _manager_log_handle.write(f"command: {python_command()} soc_manager.py\nstarted_at: {utc_now()}\n\n")
        _manager_log_handle.flush()
        kwargs: Dict[str, Any] = {
            "cwd": str(PROJECT_DIR),
            "env": child_env(),
            "stdout": _manager_log_handle,
            "stderr": subprocess.STDOUT,
        }
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        _manager_process = subprocess.Popen(
            [python_command(), str(PROJECT_DIR / "soc_manager.py")],
            **kwargs,
        )
        write_json_file(UI_STATE_FILE, {"manager_log": _manager_log_path.name, "started_at": utc_now()})
        return True, f"Manager started. Log: {_manager_log_path.name}"


def stop_manager_process() -> tuple[bool, str]:
    global _manager_process, _manager_log_handle
    with _manager_lock:
        if _manager_process is None or _manager_process.poll() is not None:
            _manager_process = None
            return False, "Manager is not running."
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(_manager_process.pid), "/T", "/F"],
                capture_output=True,
                text=True,
            )
            try:
                _manager_process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                _manager_process.kill()
                _manager_process.wait(timeout=5)
        else:
            _manager_process.terminate()
            try:
                _manager_process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                _manager_process.kill()
                _manager_process.wait(timeout=5)
        _manager_process = None
        if _manager_log_handle:
            _manager_log_handle.write(f"\nfinished_at: {utc_now()}\n")
            _manager_log_handle.close()
            _manager_log_handle = None
        return True, "Manager and child collector process tree stopped."


def _run_sequence(action: str, scripts: List[Path]) -> None:
    success = True
    message = "Completed successfully."
    log_path = new_log_path(action)
    started_at = utc_now()
    try:
        with log_path.open("w", encoding="utf-8") as log:
            log.write(f"job: {action}\nstarted_at: {started_at}\n\n")
            for script in scripts:
                command = [python_command(), str(script)]
                log.write(f"command: {' '.join(command)}\n")
                completed = subprocess.run(command, cwd=str(PROJECT_DIR), env=child_env(), text=True,
                                           encoding="utf-8", errors="replace", capture_output=True)
                log.write(f"return_code: {completed.returncode}\n--- stdout ---\n{completed.stdout}\n--- stderr ---\n{completed.stderr}\n")
                if completed.returncode != 0:
                    success = False
                    message = f"{script.name} failed with exit code {completed.returncode}."
                    break
            log.write(f"\nfinished_at: {utc_now()}\nstatus: {'success' if success else 'failed'}\n")
    except Exception as exc:
        success = False
        message = str(exc)
    with _jobs_lock:
        _jobs[action] = {"running": False, "success": success, "message": message,
                         "started_at": started_at, "finished_at": utc_now(), "log": log_path.name}


def start_script_action(action: str) -> tuple[bool, str]:
    scripts = SCRIPT_ACTIONS.get(action)
    if scripts is None:
        return False, "Unknown pipeline action."
    if any(not script.exists() for script in scripts):
        return False, "One or more required scripts are missing."
    with _jobs_lock:
        if _jobs.get(action, {}).get("running"):
            return False, f"{action} is already running."
        _jobs[action] = {"running": True, "success": None, "message": "Running...", "started_at": utc_now()}
    threading.Thread(target=_run_sequence, args=(action, scripts), daemon=True).start()
    return True, f"Started {action}."


def count_metrics() -> Dict[str, int]:
    queries = {
        "raw_events": "SELECT COUNT(*) FROM raw_events",
        "finalized_windows": "SELECT COUNT(*) FROM detector_windows WHERE status='finalized'",
        "alerts": "SELECT COUNT(*) FROM alerts",
        "unprocessed_alerts": "SELECT COUNT(*) FROM alerts WHERE processed_by_manager=0 AND is_suppressed_repeat=0",
        "device_baselines": "SELECT COUNT(*) FROM device_baselines",
        "baseline_findings": "SELECT COUNT(*) FROM baseline_findings",
        "knowledge_findings": "SELECT COUNT(*) FROM knowledge_findings",
        "decision_findings": "SELECT COUNT(*) FROM decision_findings",
        "response_actions": "SELECT COUNT(*) FROM response_actions",
        "reports": "SELECT COUNT(*) FROM reports",
    }
    connection = db_connection()
    try:
        return {name: int(connection.execute(query).fetchone()[0]) for name, query in queries.items()}
    finally:
        connection.close()


def read_manager_runs(limit: int = 100) -> List[Dict[str, Any]]:
    if not RUN_LOG_FILE.exists():
        return []
    runs = []
    with RUN_LOG_FILE.open("r", encoding="utf-8", errors="replace") as run_file:
        for line in run_file:
            try:
                record = json.loads(line)
                if isinstance(record, dict):
                    runs.append(record)
            except json.JSONDecodeError:
                continue
    return list(reversed(runs[-limit:]))


def simulator_request(path: str, method: str = "GET") -> Dict[str, Any]:
    config = load_json_file(CONFIG_FILES["executor"])
    base_url = str(config.get("simulated_firewall_base_url") or "http://127.0.0.1:5055").rstrip("/")
    parsed = urllib.parse.urlparse(base_url)
    if parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("The demo firewall UI only connects to a loopback address.")
    request_object = urllib.request.Request(
        f"{base_url}{path}", data=b"{}" if method == "POST" else None,
        headers={"Content-Type": "application/json"}, method=method,
    )
    timeout = max(1, int(config.get("simulated_firewall_timeout_seconds", 5)))
    with urllib.request.urlopen(request_object, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8", errors="replace"))


def recent_simulator_actions(limit: int = 10) -> List[Dict[str, Any]]:
    if not SIMULATED_FIREWALL_ACTION_LOG.exists():
        return []
    rows = []
    for line in SIMULATED_FIREWALL_ACTION_LOG.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            item = json.loads(line)
            if isinstance(item, dict):
                rows.append(item)
        except json.JSONDecodeError:
            continue
    return list(reversed(rows[-limit:]))


def simulator_reason_label(reason: Any, alert: Dict[str, Any]) -> str:
    """Return a compact scenario label while retaining the full stored reason."""
    reason_text = str(reason or "Simulated containment action")
    evidence_text = f"{reason_text} {json.dumps(alert, ensure_ascii=False)}".lower()
    if "dns" in evidence_text and any(term in evidence_text for term in ("tunnel", "exfil", "unique domain")):
        return "DNS tunneling / suspected exfiltration"
    if any(term in evidence_text for term in ("sqlmap", "nikto", "masscan", "web scanning", "http attack")):
        return "Automated web scanning / offensive tool signatures"
    return reason_text if len(reason_text) <= 70 else reason_text[:67].rstrip() + "..."


@app.context_processor
def global_template_values():
    with _jobs_lock:
        jobs = dict(_jobs)
    return {"manager_running": manager_running(), "pipeline_jobs": jobs}


@app.route("/")
def dashboard():
    recent_alerts = query_all(
        """
        SELECT a.alert_id, a.node, a.priority_score, a.created_at,
               a.processed_by_manager, d.final_verdict, d.severity
        FROM alerts a
        LEFT JOIN decision_findings d ON d.alert_id=a.alert_id
        ORDER BY a.created_at DESC LIMIT 8
        """
    )
    latest = recent_alerts[0] if recent_alerts else None
    checkpoint = query_one("SELECT * FROM collector_checkpoints ORDER BY id DESC LIMIT 1")
    return render_template(
        "dashboard.html",
        title="Dashboard",
        metrics=count_metrics(),
        recent_alerts=recent_alerts,
        latest=latest,
        checkpoint=checkpoint,
        manager_runs=read_manager_runs(6),
    )


@app.route("/pipeline")
def pipeline_control():
    orphan_collectors = find_orphan_collectors()
    return render_template(
        "pipeline_control.html",
        title="Pipeline Control",
        config=load_json_file(MANAGER_CONFIG),
        readiness=config_status(),
        logs=recent_logs(10),
        orphan_collectors=orphan_collectors,
    )


@app.post("/control/manager/<operation>")
def control_manager(operation: str):
    if operation == "start":
        ok, message = start_manager_process()
    elif operation == "stop":
        ok, message = stop_manager_process()
    else:
        abort(404)
    flash(message, "success" if ok else "warning")
    if not ok and operation == "start" and required_startup_issues():
        return redirect(url_for("configuration", tab="status"))
    return redirect(url_for("pipeline_control"))


@app.post("/control/orphan-collectors/stop")
def control_orphan_collectors():
    ok, message = stop_orphan_collectors()
    flash(message, "success" if ok else "warning")
    return redirect(url_for("pipeline_control"))


@app.post("/control/stage/<action>")
def control_stage(action: str):
    ok, message = start_script_action(action)
    flash(message, "success" if ok else "warning")
    return redirect(url_for("pipeline_control"))


@app.route("/collector")
def collector_page():
    offsets = {row["log_name"]: row for row in query_all("SELECT * FROM collector_offsets")}
    logs = []
    for log_name in REQUIRED_ZEEK_LOGS:
        path = ZEEK_DIR / log_name
        logs.append({
            "name": log_name,
            "exists": path.exists(),
            "size": path.stat().st_size if path.exists() else 0,
            "offset": offsets.get(log_name, {}),
        })
    checkpoint = query_one("SELECT * FROM collector_checkpoints ORDER BY id DESC LIMIT 1")
    return render_template("collector.html", title="Collector", logs=logs, checkpoint=checkpoint)


@app.route("/windows")
def detection_windows():
    windows = query_all("SELECT * FROM detector_windows ORDER BY window_start_ts DESC LIMIT 300")
    finalized = query_one("SELECT COUNT(*) AS count FROM detector_windows WHERE status='finalized'")["count"]
    unfinalized = query_one("SELECT COUNT(*) AS count FROM detector_windows WHERE status!='finalized'")["count"]
    chart_rows = list(reversed(windows[:60]))
    detector = load_json_file(DETECTOR_CONFIG)
    return render_template(
        "detection_windows.html",
        title="Detection Windows",
        windows=windows,
        finalized=finalized,
        unfinalized=unfinalized,
        chart_labels=[row["window_id"] for row in chart_rows],
        event_values=[row["event_count"] for row in chart_rows],
        alert_values=[row["alert_count"] for row in chart_rows],
        detector_config={"window_size_seconds": detector.get("window_size_seconds", 300),
                         "window_step_seconds": detector.get("window_step_seconds", detector.get("window_size_seconds", 300))},
    )


@app.route("/alerts")
def alerts_page():
    clauses = ["1=1"]
    parameters: List[Any] = []
    filters = {name: request.args.get(name, "").strip() for name in ("verdict", "severity", "processed", "node", "from", "to")}
    if filters["verdict"]:
        clauses.append("d.final_verdict=?")
        parameters.append(filters["verdict"])
    if filters["severity"]:
        clauses.append("d.severity=?")
        parameters.append(filters["severity"])
    if filters["processed"] in {"0", "1"}:
        clauses.append("a.processed_by_manager=?")
        parameters.append(int(filters["processed"]))
    if filters["node"]:
        clauses.append("a.node LIKE ?")
        parameters.append(f"%{filters['node']}%")
    if filters["from"]:
        clauses.append("a.created_at>=?")
        parameters.append(filters["from"])
    if filters["to"]:
        clauses.append("a.created_at<=?")
        parameters.append(filters["to"] + "T23:59:59")
    rows = query_all(
        f"""
        SELECT a.*, w.window_start_ts, w.window_end_ts,
               d.final_verdict, d.severity, d.confidence,
               r.report_path
        FROM alerts a
        LEFT JOIN detector_windows w ON w.window_id=a.window_id
        LEFT JOIN decision_findings d ON d.alert_id=a.alert_id
        LEFT JOIN reports r ON r.alert_id=a.alert_id
        WHERE {' AND '.join(clauses)}
        ORDER BY a.created_at DESC LIMIT 500
        """,
        parameters,
    )
    for row in rows:
        alert = parse_json(row["alert_json"], {})
        row["trigger_ids"] = [item.get("id") for item in alert.get("triggers", []) if item.get("id")]
    return render_template("alerts.html", title="Alerts", alerts=rows, filters=filters)


@app.route("/incident/<path:alert_id>")
def incident_detail(alert_id: str):
    row = query_one(
        """
        SELECT a.*, b.finding_json AS baseline_json, k.finding_json AS knowledge_json,
               d.decision_json, r.report_path, r.notification_path
        FROM alerts a
        LEFT JOIN baseline_findings b ON b.alert_id=a.alert_id
        LEFT JOIN knowledge_findings k ON k.alert_id=a.alert_id
        LEFT JOIN decision_findings d ON d.alert_id=a.alert_id
        LEFT JOIN reports r ON r.alert_id=a.alert_id
        WHERE a.alert_id=?
        """,
        (alert_id,),
    )
    if row is None:
        abort(404)
    actions = query_all("SELECT result_json FROM response_actions WHERE alert_id=? ORDER BY id", (alert_id,))
    return render_template(
        "incident_detail.html",
        title="Incident Detail",
        alert=parse_json(row["alert_json"], {}),
        baseline=parse_json(row["baseline_json"], {}),
        knowledge=parse_json(row["knowledge_json"], {}),
        decision=parse_json(row["decision_json"], {}),
        actions=[parse_json(item["result_json"], {}) for item in actions],
        report_path=row["report_path"],
        notification_path=row["notification_path"],
    )


@app.route("/network-graph")
def network_graph():
    top_sources = query_all("SELECT src_ip AS value, COUNT(*) AS count FROM raw_events WHERE src_ip IS NOT NULL GROUP BY src_ip ORDER BY count DESC LIMIT 10")
    top_destinations = query_all("SELECT dst_ip AS value, COUNT(*) AS count FROM raw_events WHERE dst_ip IS NOT NULL GROUP BY dst_ip ORDER BY count DESC LIMIT 10")
    domains = Counter()
    for row in query_all("SELECT event_json FROM raw_events WHERE log_name='dns.log'"):
        event = parse_json(row["event_json"], {})
        if event.get("query"):
            domains[str(event["query"])] += 1
    return render_template(
        "network_graph.html",
        title="Network Graph",
        graph_exists=NETWORK_GRAPH_FILE.exists(),
        top_sources=top_sources,
        top_destinations=top_destinations,
        top_domains=domains.most_common(10),
    )


@app.route("/network-graph/image")
def network_graph_image():
    if not NETWORK_GRAPH_FILE.exists():
        abort(404)
    return send_file(NETWORK_GRAPH_FILE, mimetype="image/png")


@app.route("/baselines")
def baselines_page():
    rows = query_all("SELECT * FROM device_baselines ORDER BY node")
    for row in rows:
        baseline = parse_json(row["baseline_json"], {})
        row["clean_windows_observed"] = baseline.get("clean_windows_observed", 0)
    return render_template("baselines.html", title="Device Baselines", baselines=rows, selected=None)


@app.route("/baselines/<path:node>")
def baseline_detail(node: str):
    rows = query_all("SELECT * FROM device_baselines ORDER BY node")
    selected_row = query_one("SELECT * FROM device_baselines WHERE node=?", (node,))
    if selected_row is None:
        abort(404)
    for row in rows:
        baseline = parse_json(row["baseline_json"], {})
        row["clean_windows_observed"] = baseline.get("clean_windows_observed", 0)
    return render_template(
        "baselines.html",
        title=f"Baseline {node}",
        baselines=rows,
        selected=parse_json(selected_row["baseline_json"], {}),
    )


@app.route("/ai-agents")
def ai_agents():
    baseline = query_all("SELECT * FROM baseline_findings ORDER BY created_at DESC LIMIT 100")
    knowledge = query_all("SELECT * FROM knowledge_findings ORDER BY created_at DESC LIMIT 100")
    decision = query_all("SELECT * FROM decision_findings ORDER BY created_at DESC LIMIT 100")
    for rows, field in ((baseline, "finding_json"), (knowledge, "finding_json"), (decision, "decision_json")):
        for row in rows:
            row["payload"] = parse_json(row[field], {})
    return render_template("ai_agents.html", title="AI Agents", baseline=baseline, knowledge=knowledge, decision=decision)


@app.route("/actions")
def response_actions():
    rows = query_all("SELECT * FROM response_actions ORDER BY created_at DESC LIMIT 300")
    for row in rows:
        row["payload"] = parse_json(row["result_json"], {})
    simulator = {"health": "offline", "blocked_hosts": [], "error": None}
    try:
        health = simulator_request("/health")
        blocked = simulator_request("/blocked-hosts")
        blocked_hosts = blocked.get("blocked_hosts", [])
        audit_rows = recent_simulator_actions(100)
        for host in blocked_hosts:
            alert_row = query_one("SELECT alert_json FROM alerts WHERE alert_id=?", (host.get("alert_id"),))
            alert = parse_json(alert_row["alert_json"], {}) if alert_row else {}
            latest_action = next((item for item in audit_rows if item.get("ip") == host.get("ip")), {})
            host["reason_label"] = simulator_reason_label(host.get("reason"), alert)
            host["action_result"] = latest_action.get("result", {})
        simulator.update({"health": health.get("status", "unknown"), "blocked_hosts": blocked_hosts})
    except (OSError, ValueError, urllib.error.URLError, json.JSONDecodeError) as exc:
        simulator["error"] = str(exc)
    return render_template(
        "response_actions.html", title="Response Actions", actions=rows,
        simulator=simulator, simulator_actions=recent_simulator_actions(),
    )


@app.post("/actions/simulated-firewall/reset")
def reset_simulated_firewall():
    try:
        simulator_request("/reset", method="POST")
        flash("Demo firewall blocklist reset.", "success")
    except (OSError, ValueError, urllib.error.URLError, json.JSONDecodeError) as exc:
        flash(f"Could not reset the demo firewall: {exc}", "warning")
    return redirect(url_for("response_actions"))


@app.route("/reports")
def reports_page():
    reports = query_all("SELECT * FROM reports ORDER BY created_at DESC")
    selected = None
    selected_kind = request.args.get("kind", "")
    selected_id = request.args.get("view", type=int)
    if selected_id is not None and selected_kind in {"report", "notification"}:
        selected = next((row for row in reports if row["id"] == selected_id), None)
        if selected is not None:
            path_value = selected["report_path"] if selected_kind == "report" else selected["notification_path"]
            filename = basename_filter(path_value)
            directory = REPORTS_DIR if selected_kind == "report" else NOTIFICATIONS_DIR
            candidate = (directory / filename).resolve()
            try:
                candidate.relative_to(directory.resolve())
                content = candidate.read_text(encoding="utf-8", errors="replace")
                selected = {
                    "id": selected_id,
                    "kind": selected_kind,
                    "title": "Incident Report" if selected_kind == "report" else "Notification",
                    "html": render_markdown_safe(content),
                }
            except (OSError, ValueError):
                flash("The selected report content could not be opened.", "warning")
                selected = None
    return render_template(
        "reports.html",
        title="Reports / Notifications",
        reports=reports,
        selected=selected,
    )


@app.route("/files/<kind>/<filename>")
def generated_file(kind: str, filename: str):
    if Path(filename).name != filename:
        abort(404)
    directories = {"report": REPORTS_DIR, "notification": NOTIFICATIONS_DIR}
    directory = directories.get(kind)
    if directory is None:
        abort(404)
    as_attachment = request.args.get("download") == "1"
    return send_from_directory(directory, filename, as_attachment=as_attachment)


@app.route("/configuration", methods=["GET", "POST"])
def configuration():
    selected = request.values.get("tab", "manager")
    if selected not in set(CONFIG_FILES) | {"status"}:
        selected = "manager"
    if selected == "status":
        return render_template("configuration.html", title="Configuration", selected=selected,
                               status=config_status(), config={}, config_json="{}")
    path = CONFIG_FILES[selected]
    if request.method == "POST":
        existing = load_json_file(path)
        try:
            if request.form.get("action_mode") == "advanced":
                submitted = json.loads(request.form.get("config_json", "{}"))
                if not isinstance(submitted, dict):
                    raise ValueError("Configuration must be a JSON object.")
                submitted = preserve_hidden_secrets(submitted, existing)
            else:
                submitted = build_gui_config(selected, existing)
            write_json_file(path, submitted)
            flash(f"Saved {path.name}.", "success")
            return redirect(url_for("configuration", tab=selected))
        except (json.JSONDecodeError, ValueError) as exc:
            flash(f"Configuration was not saved: {exc}", "warning")
    config = load_json_file(path)
    if selected == "executor":
        config.setdefault("verify_ssl", config.get("opnsense_verify_ssl", False))
    elif selected == "report":
        config.setdefault("email_enabled", config.get("send_email", False))
        config.setdefault("email_mode", config.get("email_provider", "disabled"))
    displayed = json.dumps(mask_secrets(config), indent=2, ensure_ascii=False)
    return render_template("configuration.html", title="Configuration", selected=selected, config=config,
                           config_json=displayed, status=config_status(), mask=MASK)


@app.route("/logs")
def logs_page():
    return render_template("logs.html", title="Pipeline Logs", logs=recent_logs())


@app.route("/logs/<filename>")
def job_log(filename: str):
    if Path(filename).name != filename or "/" in filename or "\\" in filename or not filename.endswith(".log"):
        abort(404)
    return send_from_directory(LOGS_DIR, filename, as_attachment=request.args.get("download") == "1", mimetype="text/plain")


@app.route("/statistics")
def statistics():
    def grouped(query: str):
        rows = query_all(query)
        return {"labels": [str(row["label"]) for row in rows], "values": [row["value"] for row in rows]}

    trigger_counts = Counter()
    domain_counts = Counter()
    for row in query_all("SELECT alert_json FROM alerts"):
        alert = parse_json(row["alert_json"], {})
        trigger_counts.update(item.get("id") for item in alert.get("triggers", []) if item.get("id"))
    for row in query_all("SELECT event_json FROM raw_events WHERE log_name='dns.log'"):
        event = parse_json(row["event_json"], {})
        if event.get("query"):
            domain_counts[str(event["query"])] += 1

    charts = {
        "events_by_log": grouped("SELECT log_name AS label, COUNT(*) AS value FROM raw_events GROUP BY log_name ORDER BY value DESC"),
        "alerts_over_time": grouped("SELECT substr(created_at,1,10) AS label, COUNT(*) AS value FROM alerts GROUP BY label ORDER BY label"),
        "severity": grouped("SELECT COALESCE(severity,'unknown') AS label, COUNT(*) AS value FROM decision_findings GROUP BY label"),
        "verdict": grouped("SELECT COALESCE(final_verdict,'unknown') AS label, COUNT(*) AS value FROM decision_findings GROUP BY label"),
        "baseline": grouped("SELECT COALESCE(baseline_status,'unknown') AS label, COUNT(*) AS value FROM device_baselines GROUP BY label"),
        "actions": grouped("SELECT COALESCE(action_type,'unknown') AS label, COUNT(*) AS value FROM response_actions GROUP BY label"),
        "sources": grouped("SELECT src_ip AS label, COUNT(*) AS value FROM raw_events WHERE src_ip IS NOT NULL GROUP BY src_ip ORDER BY value DESC LIMIT 10"),
        "destinations": grouped("SELECT dst_ip AS label, COUNT(*) AS value FROM raw_events WHERE dst_ip IS NOT NULL GROUP BY dst_ip ORDER BY value DESC LIMIT 10"),
        "reports": grouped("SELECT substr(created_at,1,10) AS label, COUNT(*) AS value FROM reports GROUP BY label ORDER BY label"),
        "triggers": {"labels": [item[0] for item in trigger_counts.most_common(10)], "values": [item[1] for item in trigger_counts.most_common(10)]},
        "domains": {"labels": [item[0] for item in domain_counts.most_common(10)], "values": [item[1] for item in domain_counts.most_common(10)]},
    }
    return render_template("statistics.html", title="Statistics", charts=charts)


@app.route("/run-history")
def run_history():
    state_rows = query_all("SELECT * FROM manager_state ORDER BY key")
    return render_template("run_history.html", title="Manager Run History", runs=read_manager_runs(200), state_rows=state_rows)


@app.route("/demo")
def demo_mode():
    latest_alert = query_one("SELECT alert_id FROM alerts ORDER BY created_at DESC LIMIT 1")
    return render_template("demo_mode.html", title="Demo Mode", latest_alert=latest_alert)


@app.errorhandler(404)
def not_found(_error):
    return render_template("base.html", title="Not Found", standalone_message="The requested resource was not found."), 404


if __name__ == "__main__":
    soc_db.init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
