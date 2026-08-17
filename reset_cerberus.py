from pathlib import Path
import shutil

PROJECT_ROOT = Path(__file__).resolve().parent

FILES_TO_DELETE = [
    "soc_events.db",
    "soc_events.db-wal",
    "soc_events.db-shm",

    "zeek_events.jsonl",
    "graph_findings.jsonl",
    "alert_history.jsonl",
    "device_baselines.json",

    "baseline_llm_findings.jsonl",
    "knowledge_llm_findings.jsonl",
    "decision_llm_findings.jsonl",
    "response_actions.jsonl",
    "report_llm_findings.jsonl",

    "manager_runs.jsonl",
    "manager_state.json",

    "network_graph.png",

    "simulated_firewall_state.json",
    "simulated_firewall_actions.jsonl",
]

FOLDERS_TO_DELETE = [
    "reports",
    "notifications",
]

LOG_FOLDERS_TO_CLEAR = [
    "web_ui/logs",
]


def delete_file(relative_path: str):
    path = PROJECT_ROOT / relative_path
    if path.exists() and path.is_file():
        path.unlink()
        print(f"Deleted file: {relative_path}")


def delete_folder(relative_path: str):
    path = PROJECT_ROOT / relative_path
    if path.exists() and path.is_dir():
        shutil.rmtree(path)
        print(f"Deleted folder: {relative_path}")


def clear_log_folder(relative_path: str):
    path = PROJECT_ROOT / relative_path
    if path.exists() and path.is_dir():
        for item in path.iterdir():
            if item.is_file() and item.suffix == ".log":
                item.unlink()
                print(f"Deleted log: {item.relative_to(PROJECT_ROOT)}")


def main():
    print("Resetting Cerberus runtime data...")
    print(f"Project root: {PROJECT_ROOT}")
    print()

    for file_name in FILES_TO_DELETE:
        delete_file(file_name)

    for folder_name in FOLDERS_TO_DELETE:
        delete_folder(folder_name)

    for log_folder in LOG_FOLDERS_TO_CLEAR:
        clear_log_folder(log_folder)

    print()
    print("Cleanup complete.")
    print("Zeek files were NOT deleted.")
    print("Now run: python soc_db.py")


if __name__ == "__main__":
    main()