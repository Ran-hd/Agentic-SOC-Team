from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from collections import Counter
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

CONFIG_FILES = {
    "manager": MANAGER_CONFIG,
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
}

REQUIRED_ZEEK_LOGS = ["conn.log", "dns.log", "ssl.log", "http.log", "files.log"]
SECRET_KEYS = {"llm_api_key", "opnsense_api_key", "opnsense_api_secret", "smtp_password", "smtp_username"}
MASK = "********"

_manager_lock = threading.Lock()
_manager_process: Optional[subprocess.Popen] = None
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


def manager_running() -> bool:
    global _manager_process
    with _manager_lock:
        if _manager_process is not None and _manager_process.poll() is not None:
            _manager_process = None
        return _manager_process is not None


def start_manager_process() -> tuple[bool, str]:
    global _manager_process
    with _manager_lock:
        if _manager_process is not None and _manager_process.poll() is None:
            return False, "Manager is already running."
        kwargs: Dict[str, Any] = {
            "cwd": str(PROJECT_DIR),
            "env": child_env(),
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
        }
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        _manager_process = subprocess.Popen(
            [python_command(), str(PROJECT_DIR / "soc_manager.py")],
            **kwargs,
        )
        return True, "Manager started in the background."


def stop_manager_process() -> tuple[bool, str]:
    global _manager_process
    with _manager_lock:
        if _manager_process is None or _manager_process.poll() is not None:
            _manager_process = None
            return False, "Manager is not running."
        _manager_process.terminate()
        try:
            _manager_process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            _manager_process.kill()
            _manager_process.wait(timeout=5)
        _manager_process = None
        return True, "Manager stopped."


def _run_sequence(action: str, scripts: List[Path]) -> None:
    success = True
    message = "Completed successfully."
    try:
        for script in scripts:
            completed = subprocess.run(
                [python_command(), str(script)],
                cwd=str(PROJECT_DIR),
                env=child_env(),
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
            )
            if completed.returncode != 0:
                success = False
                message = f"{script.name} failed with exit code {completed.returncode}."
                break
    except Exception as exc:
        success = False
        message = str(exc)
    with _jobs_lock:
        _jobs[action] = {"running": False, "success": success, "message": message}


def start_script_action(action: str) -> tuple[bool, str]:
    scripts = SCRIPT_ACTIONS.get(action)
    if scripts is None:
        return False, "Unknown pipeline action."
    if any(not script.exists() for script in scripts):
        return False, "One or more required scripts are missing."
    with _jobs_lock:
        if _jobs.get(action, {}).get("running"):
            return False, f"{action} is already running."
        _jobs[action] = {"running": True, "success": None, "message": "Running..."}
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
    return render_template(
        "pipeline_control.html",
        title="Pipeline Control",
        config=load_json_file(MANAGER_CONFIG),
    )


@app.post("/control/manager/<operation>")
def control_manager(operation: str):
    if operation == "start":
        ok, message = start_manager_process()
    elif operation == "stop":
        ok, message = stop_manager_process()
    elif operation == "once":
        if str(load_json_file(MANAGER_CONFIG).get("mode", "live")).lower() != "once":
            ok, message = False, "Set manager_config.json mode to 'once' before running one cycle."
        else:
            ok, message = start_manager_process()
    else:
        abort(404)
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
    return render_template("collector.html", title="Collector / Zeek Logs", logs=logs, checkpoint=checkpoint)


@app.route("/windows")
def detection_windows():
    windows = query_all("SELECT * FROM detector_windows ORDER BY window_start_ts DESC LIMIT 300")
    finalized = query_one("SELECT COUNT(*) AS count FROM detector_windows WHERE status='finalized'")["count"]
    unfinalized = query_one("SELECT COUNT(*) AS count FROM detector_windows WHERE status!='finalized'")["count"]
    chart_rows = list(reversed(windows[:60]))
    return render_template(
        "detection_windows.html",
        title="Detection Windows",
        windows=windows,
        finalized=finalized,
        unfinalized=unfinalized,
        chart_labels=[row["window_id"] for row in chart_rows],
        event_values=[row["event_count"] for row in chart_rows],
        alert_values=[row["alert_count"] for row in chart_rows],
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
    return render_template("response_actions.html", title="Response Actions", actions=rows)


@app.route("/reports")
def reports_page():
    return render_template("reports.html", title="Reports / Notifications", reports=query_all("SELECT * FROM reports ORDER BY created_at DESC"))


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
    if selected not in CONFIG_FILES:
        selected = "manager"
    path = CONFIG_FILES[selected]
    if request.method == "POST":
        existing = load_json_file(path)
        try:
            submitted = json.loads(request.form.get("config_json", "{}"))
            if not isinstance(submitted, dict):
                raise ValueError("Configuration must be a JSON object.")
            write_json_file(path, preserve_hidden_secrets(submitted, existing))
            flash(f"Saved {path.name}.", "success")
            return redirect(url_for("configuration", tab=selected))
        except (json.JSONDecodeError, ValueError) as exc:
            flash(f"Configuration was not saved: {exc}", "warning")
    displayed = json.dumps(mask_secrets(load_json_file(path)), indent=2, ensure_ascii=False)
    return render_template("configuration.html", title="Configuration", selected=selected, config_json=displayed)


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
