"""
soc_manager_live.py

Live Manager / Orchestrator for the Agentic SOC Team project.

What it does:
- Optionally starts collector.py as a background process.
- Repeatedly runs the analysis pipeline every analysis_interval_seconds.
- Keeps the detector window logic inside graph_detector.py.
  Current detector setting is expected to be 5-minute non-overlapping windows.
- Updates the baseline from clean traffic.
- Runs the LLM agents, executor, and report writer only when new alerts exist
  unless the config says otherwise.
- Tracks processed alerts and manager state in SQLite.
- Keeps manager_state.json and manager_runs.jsonl as compatibility logs.

This script is NOT an LLM and does NOT decide severity or execute firewall
logic itself. It only coordinates the existing scripts.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import soc_db


# ==========================
# PATH CONFIGURATION
# ==========================

PROJECT_DIR = Path(__file__).resolve().parent
CONFIG_FILE = PROJECT_DIR / "manager_config.json"
STATE_FILE = PROJECT_DIR / "manager_state.json"
RUN_LOG_FILE = PROJECT_DIR / "manager_runs.jsonl"

# Existing project scripts
SCRIPTS = {
    "collector": PROJECT_DIR / "collector.py",
    "detector": PROJECT_DIR / "graph_detector.py",
    "baseline_builder": PROJECT_DIR / "baseline_builder.py",
    "baseline_llm": PROJECT_DIR / "baseline_llm_agent.py",
    "knowledge_llm": PROJECT_DIR / "knowledge_llm_agent.py",
    "decision_llm": PROJECT_DIR / "decision_llm_agent.py",
    "response_executor": PROJECT_DIR / "response_executor.py",
    "report_llm": PROJECT_DIR / "report_llm_agent.py",
}

ZEEK_FILES_DIR = PROJECT_DIR / "zeek_files"


# ==========================
# DEFAULT CONFIGURATION
# ==========================

DEFAULT_CONFIG: Dict[str, Any] = {
    # live = keep running until CTRL+C or max_live_iterations is reached
    # once = run one manager cycle then stop
    "mode": "live",

    # This is NOT the detector window step.
    # It only controls how often the manager wakes up and runs the detector/pipeline.
    "analysis_interval_seconds": 300,

    # true is useful for demos with existing Zeek logs.
    # false is useful for real live monitoring where you want to wait for the first full interval.
    "run_first_analysis_immediately": True,

    # 0 means run forever in live mode.
    "max_live_iterations": 0,

    # Start collector.py as a background process.
    # collector.py continuously reads zeek_files/*.log and writes SQLite raw_events.
    "run_collector": True,
    # true = live mode with startup catch-up; false = live mode from now only.
    # Saved SQLite collector offsets always take precedence over this setting.
    "collector_read_existing_logs": True,
    "collector_warmup_seconds": 10,
    "stop_collector_when_manager_stops": True,

    # Pipeline stages
    "run_detector": True,
    "update_baseline": True,
    "run_baseline_llm": True,
    "run_knowledge_llm": True,
    "run_decision_llm": True,
    "run_response_executor": True,
    "run_report_llm": True,

    # In live mode, normally we only spend LLM/API/report work on new alerts.
    "skip_ai_when_no_new_alerts": True,

    # Safety / debugging
    "stop_on_step_error": False,
    "show_step_output": True,
    "python_executable": "",

    # Documentation for the current detector setup.
    # These are not applied by the manager yet; graph_detector.py still owns them.
    "detector_window_note": "Current graph_detector.py is expected to use 300-second window size and 300-second step: 5-minute non-overlapping windows.",
}


# ==========================
# BASIC HELPERS
# ==========================


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def compact_utc_for_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def read_json_file(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    try:
        with path.open("r", encoding="utf-8", errors="replace") as file:
            data = json.load(file)
        return data if isinstance(data, dict) else {}
    except json.JSONDecodeError:
        print(f"[!] Could not parse {path.name}. Using defaults/empty state.")
        return {}


def write_json_file(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=2, ensure_ascii=False)


def append_jsonl(path: Path, record: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(record, ensure_ascii=False) + "\n")


def load_config() -> Dict[str, Any]:
    config = dict(DEFAULT_CONFIG)
    if CONFIG_FILE.exists():
        config.update(read_json_file(CONFIG_FILE))
    else:
        print(f"[!] {CONFIG_FILE.name} not found. Using default live config.")
    return config


def load_state() -> Dict[str, Any]:
    state = {
        "created_at": now_utc(),
        "last_manager_run": None,
        "last_iteration": 0,
        "last_run_at": None,
        "updated_at": None,
    }
    with soc_db.connect_db() as connection:
        rows = connection.execute(
            "SELECT key, value FROM manager_state"
        ).fetchall()
    for row in rows:
        state[row["key"]] = soc_db.json_loads(row["value"], row["value"])
    return state


def save_state(state: Dict[str, Any]) -> None:
    state["updated_at"] = now_utc()
    keys = ["last_manager_run", "last_iteration", "last_run_at", "updated_at"]
    with soc_db.connect_db() as connection:
        with connection:
            for key in keys:
                connection.execute(
                    """
                    INSERT INTO manager_state (key, value, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET
                        value = excluded.value,
                        updated_at = excluded.updated_at
                    """,
                    (key, soc_db.json_dumps(state.get(key)), state["updated_at"]),
                )
    write_json_file(STATE_FILE, state)


def child_env() -> Dict[str, str]:
    env = os.environ.copy()
    # Helps avoid Windows console encoding errors in child Python scripts.
    env.setdefault("PYTHONUTF8", "1")
    env.setdefault("PYTHONIOENCODING", "utf-8")
    return env


def python_command(config: Dict[str, Any]) -> str:
    configured = str(config.get("python_executable", "")).strip()
    return configured or sys.executable


def script_exists(step_name: str) -> bool:
    script = SCRIPTS[step_name]
    if not script.exists():
        print(f"[!] Missing script for {step_name}: {script}")
        return False
    return True


def zeek_files_available() -> bool:
    required = ["conn.log", "dns.log", "ssl.log", "http.log", "files.log"]
    if not ZEEK_FILES_DIR.exists():
        print(f"[!] Missing Zeek folder: {ZEEK_FILES_DIR}")
        return False
    missing = [name for name in required if not (ZEEK_FILES_DIR / name).exists()]
    if missing:
        print(f"[!] Missing Zeek log files in {ZEEK_FILES_DIR}: {', '.join(missing)}")
        return False
    return True


# ==========================
# ALERT HELPERS
# ==========================


def current_alert_count() -> int:
    with soc_db.connect_db() as connection:
        row = connection.execute("SELECT COUNT(*) AS count FROM alerts").fetchone()
    return int(row["count"])


def find_new_alert_ids() -> List[str]:
    with soc_db.connect_db() as connection:
        rows = connection.execute(
            """
            SELECT alert_id
            FROM alerts
            WHERE processed_by_manager = 0
              AND is_suppressed_repeat = 0
            ORDER BY created_at, alert_id
            """
        ).fetchall()
    return [str(row["alert_id"]) for row in rows]


def mark_alerts_processed(alert_ids: List[str]) -> None:
    if not alert_ids:
        return

    placeholders = ",".join("?" for _ in alert_ids)
    processed_at = now_utc()
    with soc_db.connect_db() as connection:
        with connection:
            connection.execute(
                f"""
                UPDATE alerts
                SET processed_by_manager = 1,
                    processed_at = ?
                WHERE processed_by_manager = 0
                  AND alert_id IN ({placeholders})
                """,
                (processed_at, *alert_ids),
            )


# ==========================
# PROCESS RUNNERS
# ==========================


def start_collector(config: Dict[str, Any]) -> Optional[subprocess.Popen]:
    if not script_exists("collector"):
        return None
    if not zeek_files_available():
        return None

    command = [python_command(config), str(SCRIPTS["collector"])]
    collector_env = child_env()
    read_existing_logs = bool(config.get("collector_read_existing_logs", True))
    collector_env["COLLECTOR_READ_EXISTING_LOGS"] = str(read_existing_logs).lower()
    print(f"[+] Starting collector in background: {SCRIPTS['collector'].name}")
    print(f"[+] Collector command: {' '.join(command)}")
    print(f"[+] Collector read existing logs: {read_existing_logs}")

    # Inherit stdout/stderr so the user can see collector logs.
    # Use UTF-8 env to reduce Windows encoding issues.
    return subprocess.Popen(
        command,
        cwd=str(PROJECT_DIR),
        env=collector_env,
    )


def stop_collector(process: Optional[subprocess.Popen]) -> None:
    if process is None:
        return
    if process.poll() is not None:
        return

    print("[+] Stopping collector...")
    try:
        if os.name == "nt":
            process.terminate()
        else:
            process.send_signal(signal.SIGINT)
        process.wait(timeout=10)
    except Exception:
        process.kill()


def run_step(step_name: str, config: Dict[str, Any]) -> Tuple[bool, int]:
    if not script_exists(step_name):
        return False, -1

    script = SCRIPTS[step_name]
    command = [python_command(config), str(script)]

    print(f"\n[+] Running {step_name}: {script.name}")
    completed = subprocess.run(
        command,
        cwd=str(PROJECT_DIR),
        env=child_env(),
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
    )

    show_output = bool(config.get("show_step_output", True))
    if show_output:
        if completed.stdout:
            print(completed.stdout, end="" if completed.stdout.endswith("\n") else "\n")
        if completed.stderr:
            print(completed.stderr, end="" if completed.stderr.endswith("\n") else "\n")

    success = completed.returncode == 0
    if not success:
        print(f"[!] Step failed: {step_name} returned code {completed.returncode}")

    return success, completed.returncode


def run_required_step(step_name: str, config: Dict[str, Any]) -> bool:
    success, _ = run_step(step_name, config)
    if not success and bool(config.get("stop_on_step_error", False)):
        raise RuntimeError(f"Step failed: {step_name}")
    return success


# ==========================
# SNAPSHOT / LOGGING
# ==========================


def output_snapshot() -> Dict[str, Any]:
    queries = {
        "raw_events": "SELECT COUNT(*) FROM raw_events",
        "detector_windows": "SELECT COUNT(*) FROM detector_windows WHERE status = 'finalized'",
        "alerts": "SELECT COUNT(*) FROM alerts",
        "unprocessed_alerts": (
            "SELECT COUNT(*) FROM alerts "
            "WHERE processed_by_manager = 0 AND is_suppressed_repeat = 0"
        ),
        "device_baselines": "SELECT COUNT(*) FROM device_baselines",
        "baseline_findings": "SELECT COUNT(*) FROM baseline_findings",
        "knowledge_findings": "SELECT COUNT(*) FROM knowledge_findings",
        "decision_findings": "SELECT COUNT(*) FROM decision_findings",
        "response_actions": "SELECT COUNT(*) FROM response_actions",
        "reports": "SELECT COUNT(*) FROM reports",
    }
    snapshot: Dict[str, Any] = {}
    with soc_db.connect_db() as connection:
        for name, query in queries.items():
            snapshot[name] = int(connection.execute(query).fetchone()[0])
    return snapshot


def print_snapshot(snapshot: Dict[str, Any]) -> None:
    print("[+] SQLite snapshot:")
    for name, count in snapshot.items():
        print(f"    - {name}: {count}")


# ==========================
# MANAGER ITERATION
# ==========================


def run_analysis_iteration(config: Dict[str, Any], state: Dict[str, Any], iteration: int) -> Dict[str, Any]:
    run_id = f"manager:{compact_utc_for_id()}:iter{iteration}"

    print("\n" + "=" * 72)
    print(f"[+] Agentic SOC Live Manager Iteration: {run_id}")
    print(f"[+] Project folder: {PROJECT_DIR}")
    print("=" * 72)

    iteration_log: Dict[str, Any] = {
        "run_id": run_id,
        "started_at": now_utc(),
        "iteration": iteration,
        "mode": config.get("mode"),
        "analysis_interval_seconds": config.get("analysis_interval_seconds"),
        "steps": [],
        "new_alert_ids": [],
        "finished_at": None,
        "success": True,
    }

    if bool(config.get("run_detector", True)):
        ok = run_required_step("detector", config)
        iteration_log["steps"].append({"name": "detector", "success": ok})
        if not ok:
            iteration_log["success"] = False

    new_alert_ids = find_new_alert_ids()
    iteration_log["new_alert_ids"] = new_alert_ids

    print(f"[+] Alerts in SQLite: {current_alert_count()}")
    print(f"[+] New unprocessed alerts: {len(new_alert_ids)}")
    if new_alert_ids:
        for alert_id in new_alert_ids:
            print(f"    - {alert_id}")

    # Keep baseline learning/updating even if there are no alerts.
    if bool(config.get("update_baseline", True)):
        ok = run_required_step("baseline_builder", config)
        iteration_log["steps"].append({"name": "baseline_builder", "success": ok})
        if not ok:
            iteration_log["success"] = False

    no_new_alerts = len(new_alert_ids) == 0
    if no_new_alerts and bool(config.get("skip_ai_when_no_new_alerts", True)):
        print("[+] No new unprocessed SQLite alerts. Skipping AI agents, executor, and report writer.")
        iteration_log["skipped_ai_reason"] = "no_new_unprocessed_sqlite_alerts"
    else:
        downstream_success = bool(iteration_log["success"])
        ordered_ai_steps = [
            ("baseline_llm", "run_baseline_llm"),
            ("knowledge_llm", "run_knowledge_llm"),
            ("decision_llm", "run_decision_llm"),
            ("response_executor", "run_response_executor"),
            ("report_llm", "run_report_llm"),
        ]

        for step_name, config_key in ordered_ai_steps:
            if bool(config.get(config_key, True)):
                ok = run_required_step(step_name, config)
                iteration_log["steps"].append({"name": step_name, "success": ok})
                if not ok:
                    iteration_log["success"] = False
                    downstream_success = False

        if new_alert_ids and downstream_success:
            mark_alerts_processed(new_alert_ids)
            iteration_log["alerts_marked_processed"] = len(new_alert_ids)
            print(f"[+] Marked {len(new_alert_ids)} SQLite alert(s) as processed")
        elif new_alert_ids:
            iteration_log["alerts_marked_processed"] = 0
            print("[!] Downstream processing was not fully successful; alerts remain unprocessed")

    state["last_manager_run"] = run_id
    state["last_iteration"] = iteration
    state["last_run_at"] = now_utc()
    save_state(state)

    iteration_log["snapshot"] = output_snapshot()
    iteration_log["finished_at"] = now_utc()
    append_jsonl(RUN_LOG_FILE, iteration_log)

    print("\n" + "=" * 72)
    print(f"[+] Manager iteration finished: {'success' if iteration_log['success'] else 'partial/failure'}")
    print(f"[+] Manager state: {STATE_FILE}")
    print(f"[+] Manager log: {RUN_LOG_FILE}")
    print_snapshot(iteration_log["snapshot"])
    print("=" * 72)

    return iteration_log


# ==========================
# MAIN
# ==========================


def main() -> None:
    soc_db.init_db()
    print("[+] SQLite database initialized")
    config = load_config()
    state = load_state()

    mode = str(config.get("mode", "live")).lower().strip()
    if mode not in {"live", "once"}:
        print(f"[!] Unknown mode {mode!r}. Use 'live' or 'once'.")
        sys.exit(1)

    print("=" * 72)
    print("[+] Agentic SOC Live Manager starting")
    print(f"[+] Project folder: {PROJECT_DIR}")
    print(f"[+] Mode: {mode}")
    print(f"[+] Analysis interval: {config.get('analysis_interval_seconds')} seconds")
    print("[+] Detector window: controlled by graph_detector.py; current target is 300s size / 300s step")
    print("[+] Press CTRL+C to stop live mode")
    print("=" * 72)

    collector_process: Optional[subprocess.Popen] = None

    try:
        if bool(config.get("run_collector", True)):
            collector_process = start_collector(config)
            warmup = int(config.get("collector_warmup_seconds", 10) or 0)
            if collector_process is not None and warmup > 0:
                print(f"[+] Waiting {warmup} seconds for collector warmup...")
                time.sleep(warmup)

        if mode == "once":
            run_analysis_iteration(config, state, iteration=int(state.get("last_iteration", 0)) + 1)
            return

        analysis_interval = int(config.get("analysis_interval_seconds", 300) or 300)
        if analysis_interval < 10:
            print("[!] analysis_interval_seconds is very low. Raising it to 10 seconds for safety.")
            analysis_interval = 10

        max_iterations = int(config.get("max_live_iterations", 0) or 0)
        run_first = bool(config.get("run_first_analysis_immediately", True))

        iteration = int(state.get("last_iteration", 0))

        if not run_first:
            print(f"[+] Waiting {analysis_interval} seconds before first analysis cycle...")
            time.sleep(analysis_interval)

        while True:
            iteration += 1
            run_analysis_iteration(config, state, iteration=iteration)

            if max_iterations > 0 and iteration >= max_iterations:
                print(f"[+] Reached max_live_iterations={max_iterations}. Stopping.")
                break

            print(f"\n[+] Sleeping {analysis_interval} seconds until next analysis cycle...")
            time.sleep(analysis_interval)

    except KeyboardInterrupt:
        print("\n[+] Live manager stopped by user.")
    finally:
        if bool(config.get("stop_collector_when_manager_stops", True)):
            stop_collector(collector_process)
        save_state(state)
        print("[+] Manager exited cleanly.")


if __name__ == "__main__":
    main()
