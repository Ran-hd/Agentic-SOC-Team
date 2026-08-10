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
- Tracks processed alert IDs in manager_state.json so the same alert is not
  handled repeatedly in live mode.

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
from typing import Any, Dict, Iterable, List, Optional, Tuple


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

# Existing pipeline files
FILES = {
    "zeek_events": PROJECT_DIR / "zeek_events.jsonl",
    "graph_findings": PROJECT_DIR / "graph_findings.jsonl",
    "alert_history": PROJECT_DIR / "alert_history.jsonl",
    "network_graph": PROJECT_DIR / "network_graph.png",
    "device_baselines": PROJECT_DIR / "device_baselines.json",
    "baseline_llm_findings": PROJECT_DIR / "baseline_llm_findings.jsonl",
    "knowledge_llm_findings": PROJECT_DIR / "knowledge_llm_findings.jsonl",
    "decision_llm_findings": PROJECT_DIR / "decision_llm_findings.jsonl",
    "response_actions": PROJECT_DIR / "response_actions.jsonl",
    "report_llm_findings": PROJECT_DIR / "report_llm_findings.jsonl",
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
    # collector.py continuously reads zeek_files/*.log and appends zeek_events.jsonl.
    "run_collector": True,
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


def read_jsonl(path: Path) -> Iterable[Dict[str, Any]]:
    if not path.exists():
        return
    with path.open("r", encoding="utf-8", errors="replace") as file:
        for line_number, line in enumerate(file, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                print(f"[!] Skipped invalid JSON in {path.name} at line {line_number}")
                continue
            if isinstance(parsed, dict):
                yield parsed


def jsonl_record_count(path: Path) -> int:
    if not path.exists():
        return 0
    count = 0
    with path.open("r", encoding="utf-8", errors="replace") as file:
        for line in file:
            if line.strip():
                count += 1
    return count


def load_config() -> Dict[str, Any]:
    config = dict(DEFAULT_CONFIG)
    if CONFIG_FILE.exists():
        config.update(read_json_file(CONFIG_FILE))
    else:
        print(f"[!] {CONFIG_FILE.name} not found. Using default live config.")
    return config


def load_state() -> Dict[str, Any]:
    state = read_json_file(STATE_FILE)
    if not state:
        state = {
            "created_at": now_utc(),
            "processed_alert_ids": [],
            "last_manager_run": None,
            "last_iteration": 0,
        }
    if "processed_alert_ids" not in state or not isinstance(state["processed_alert_ids"], list):
        state["processed_alert_ids"] = []
    return state


def save_state(state: Dict[str, Any]) -> None:
    state["updated_at"] = now_utc()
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


def current_alert_ids() -> List[str]:
    alert_ids: List[str] = []
    for record in read_jsonl(FILES["graph_findings"]):
        if record.get("type") != "alert":
            continue
        alert_id = record.get("alert_id")
        if alert_id:
            alert_ids.append(str(alert_id))
    return alert_ids


def find_new_alert_ids(processed_alert_ids: List[str]) -> List[str]:
    processed = set(processed_alert_ids)
    return [alert_id for alert_id in current_alert_ids() if alert_id not in processed]


def mark_alerts_processed(state: Dict[str, Any], alert_ids: List[str]) -> None:
    existing = list(state.get("processed_alert_ids", []))
    seen = set(existing)
    for alert_id in alert_ids:
        if alert_id not in seen:
            existing.append(alert_id)
            seen.add(alert_id)
    state["processed_alert_ids"] = existing[-5000:]  # prevent unbounded growth


# ==========================
# PROCESS RUNNERS
# ==========================


def start_collector(config: Dict[str, Any]) -> Optional[subprocess.Popen]:
    if not script_exists("collector"):
        return None
    if not zeek_files_available():
        return None

    command = [python_command(config), str(SCRIPTS["collector"])]
    print(f"[+] Starting collector in background: {SCRIPTS['collector'].name}")
    print(f"[+] Collector command: {' '.join(command)}")

    # Inherit stdout/stderr so the user can see collector logs.
    # Use UTF-8 env to reduce Windows encoding issues.
    return subprocess.Popen(
        command,
        cwd=str(PROJECT_DIR),
        env=child_env(),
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
    snapshot: Dict[str, Any] = {}
    for name, path in FILES.items():
        if path.suffix == ".jsonl":
            snapshot[name] = {
                "exists": path.exists(),
                "records": jsonl_record_count(path),
            }
        else:
            snapshot[name] = {
                "exists": path.exists(),
                "size_bytes": path.stat().st_size if path.exists() else 0,
            }
    return snapshot


def print_snapshot(snapshot: Dict[str, Any]) -> None:
    print("[+] Output snapshot:")
    for name, info in snapshot.items():
        if "records" in info:
            print(f"    - {name}: exists={info['exists']} | records={info['records']}")
        else:
            print(f"    - {name}: exists={info['exists']} | size_bytes={info['size_bytes']}")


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

    # Detector needs zeek_events.jsonl. If collector is still warming up, skip this cycle.
    if not FILES["zeek_events"].exists() or jsonl_record_count(FILES["zeek_events"]) == 0:
        print("[!] zeek_events.jsonl is missing or empty. Waiting for collector data; skipping this analysis cycle.")
        iteration_log["success"] = False
        iteration_log["reason"] = "missing_or_empty_zeek_events"
        iteration_log["snapshot"] = output_snapshot()
        iteration_log["finished_at"] = now_utc()
        append_jsonl(RUN_LOG_FILE, iteration_log)
        print_snapshot(iteration_log["snapshot"])
        return iteration_log

    if bool(config.get("run_detector", True)):
        ok = run_required_step("detector", config)
        iteration_log["steps"].append({"name": "detector", "success": ok})
        if not ok:
            iteration_log["success"] = False

    new_alert_ids = find_new_alert_ids(list(state.get("processed_alert_ids", [])))
    iteration_log["new_alert_ids"] = new_alert_ids

    print(f"[+] Alerts in current detector output: {len(current_alert_ids())}")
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
        print("[+] No new alerts. Skipping LLM agents, executor, and report writer for this cycle.")
        iteration_log["skipped_ai_reason"] = "no_new_alerts"
    else:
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

        # Mark alerts processed after downstream stages were attempted.
        mark_alerts_processed(state, new_alert_ids)
        save_state(state)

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