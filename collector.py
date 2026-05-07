import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


# ==========================
# CONFIGURATION
# ==========================

# Folder where the FYP Python code lives
PROJECT_DIR = Path("/home/kali/Desktop/fyp")

# Folder where Zeek writes raw logs
ZEEK_LOG_DIR = Path("/home/kali/Desktop/zeek_files")

# Output file created by the collector
OUTPUT_FILE = PROJECT_DIR / "zeek_events.jsonl"

POLL_INTERVAL_SECONDS = 1

LOG_FILES = [
    "conn.log",
    "dns.log",
    "http.log",
    "files.log",
    "weird.log",
    "notice.log",
    "reporter.log",
    "packet_filter.log",
]


# ==========================
# VALUE CONVERSION
# ==========================

def convert_value(value: str, zeek_type: Optional[str]) -> Any:
    if value == "-":
        return None

    if value == "(empty)":
        return ""

    if zeek_type in {"count", "port"}:
        try:
            return int(value)
        except ValueError:
            return value

    if zeek_type in {"double", "interval", "time"}:
        try:
            return float(value)
        except ValueError:
            return value

    if zeek_type == "bool":
        if value == "T":
            return True
        if value == "F":
            return False
        return value

    if zeek_type and zeek_type.startswith("vector"):
        if value == "":
            return []
        return value.split(",")

    return value


# ==========================
# PARSING FUNCTIONS
# ==========================

def read_zeek_headers(file_path: Path) -> Dict[str, Optional[List[str]]]:
    """
    Reads #fields and #types from a Zeek log file.

    We need this because the data lines do not contain column names.
    """
    fields = None
    types = None

    if not file_path.exists():
        return {"fields": fields, "types": types}

    with file_path.open("r", encoding="utf-8", errors="replace") as file:
        for line in file:
            line = line.rstrip("\n")

            if line.startswith("#fields"):
                fields = line.split("\t")[1:]

            elif line.startswith("#types"):
                types = line.split("\t")[1:]

            # After headers, the real data starts.
            # We can stop once we already found both.
            if fields is not None and types is not None:
                break

    return {"fields": fields, "types": types}


def parse_zeek_data_line(
    line: str,
    fields: List[str],
    types: Optional[List[str]],
    log_type: str
) -> Optional[Dict[str, Any]]:
    values = line.rstrip("\n").split("\t")

    if len(values) != len(fields):
        print(f"[!] Skipped malformed {log_type} line")
        return None

    event: Dict[str, Any] = {
        "log_type": log_type
    }

    for index, field_name in enumerate(fields):
        zeek_type = types[index] if types and index < len(types) else None
        event[field_name] = convert_value(values[index], zeek_type)

    return event


def append_json_event(event: Dict[str, Any]) -> None:
    with OUTPUT_FILE.open("a", encoding="utf-8") as output:
        output.write(json.dumps(event, ensure_ascii=False) + "\n")


# ==========================
# MONITORING LOGIC
# ==========================

def monitor_logs(read_existing_logs: bool = True) -> None:
    print("[+] Zeek Collector started")
    print(f"[+] Monitoring folder: {ZEEK_LOG_DIR}")
    print(f"[+] Output file: {OUTPUT_FILE}")
    print("[+] Press CTRL+C to stop\n")

    file_states: Dict[Path, Dict[str, Any]] = {}

    for log_name in LOG_FILES:
        file_path = ZEEK_LOG_DIR / log_name
        log_type = log_name.replace(".log", "")

        headers = read_zeek_headers(file_path)

        if read_existing_logs:
            start_position = 0
        else:
            start_position = file_path.stat().st_size if file_path.exists() else 0

        file_states[file_path] = {
            "position": start_position,
            "fields": headers["fields"],
            "types": headers["types"],
            "log_type": log_type
        }

        if file_path.exists():
            print(f"[+] Found {log_name}")

            if headers["fields"]:
                print(f"    └── Headers loaded")
            else:
                print(f"    └── No headers yet")

    print()

    while True:
        try:
            for file_path, state in file_states.items():

                if not file_path.exists():
                    continue

                current_size = file_path.stat().st_size

                # If Zeek recreated or cleared the file
                if current_size < state["position"]:
                    state["position"] = 0
                    state["fields"] = None
                    state["types"] = None

                with file_path.open("r", encoding="utf-8", errors="replace") as log_file:
                    log_file.seek(state["position"])
                    new_lines = log_file.readlines()
                    state["position"] = log_file.tell()

                for line in new_lines:
                    line = line.rstrip("\n")

                    if not line:
                        continue

                    if line.startswith("#"):
                        if line.startswith("#fields"):
                            state["fields"] = line.split("\t")[1:]

                        elif line.startswith("#types"):
                            state["types"] = line.split("\t")[1:]

                        continue

                    if state["fields"] is None:
                        print(f"[!] Cannot parse {state['log_type']} yet: missing #fields")
                        continue

                    event = parse_zeek_data_line(
                        line=line,
                        fields=state["fields"],
                        types=state["types"],
                        log_type=state["log_type"]
                    )

                    if event:
                        append_json_event(event)
                        print(f"[+] Parsed {event['log_type']} event")

        except KeyboardInterrupt:
            print("\n[+] Collector stopped")
            break

        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    monitor_logs(read_existing_logs=True)