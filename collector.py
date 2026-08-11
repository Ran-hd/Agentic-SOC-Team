import json
import os
import queue
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from soc_db import connect_db, init_db, json_dumps, utc_now_iso


# ==========================
# CONFIGURATION
# ==========================

# Folder where the FYP Python code lives
PROJECT_DIR = Path(__file__).resolve().parent

# Folder where Zeek writes raw logs
ZEEK_LOG_DIR = PROJECT_DIR / "zeek_files"

# Compatibility export. SQLite raw_events is the source of truth.
OUTPUT_FILE = PROJECT_DIR / "zeek_events.jsonl"

POLL_INTERVAL_SECONDS = 1
WRITER_BATCH_SIZE = 100
WRITER_FLUSH_SECONDS = 1.0
CHECKPOINT_INTERVAL_SECONDS = 3.0

LOG_FILES = [
    "conn.log",
    "dns.log",
    "ssl.log",
    "http.log",
    "files.log"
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


# ==========================
# MONITORING LOGIC
# ==========================

WRITER_STOP = object()


def load_database_offset(log_name: str) -> Optional[Dict[str, Any]]:
    with connect_db() as connection:
        row = connection.execute(
            """
            SELECT log_generation, byte_position
            FROM collector_offsets
            WHERE log_name = ?
            """,
            (log_name,),
        ).fetchone()

    return dict(row) if row is not None else None


def reader_worker(
    log_name: str,
    read_existing_logs: bool,
    event_queue: queue.Queue,
    stop_event: threading.Event,
    status_lock: threading.Lock,
    runtime_status: Dict[str, Dict[str, Any]],
) -> None:
    print(f"[+] Started reader thread for {log_name}")
    file_path = ZEEK_LOG_DIR / log_name
    log_type = log_name.replace(".log", "")

    try:
        saved_offset = load_database_offset(log_name)
        if saved_offset is not None:
            position = int(saved_offset["byte_position"])
            log_generation = int(saved_offset["log_generation"])
            print(f"[+] Resuming {log_name} from saved position {position}")
        elif read_existing_logs:
            position = 0
            log_generation = 0
            print(f"[+] Starting {log_name} from beginning")
        else:
            position = file_path.stat().st_size if file_path.exists() else 0
            log_generation = 0
            print(f"[+] Starting {log_name} from end")

        headers = read_zeek_headers(file_path)
        last_reported_position: Optional[int] = None
        last_reported_size: Optional[int] = None
        last_reported_modified_time: Optional[float] = None

        while not stop_event.is_set():
            if not file_path.exists():
                with status_lock:
                    runtime_status[log_name] = {
                        "observed_file_size": 0,
                        "observed_generation": log_generation,
                    }
                if last_reported_position is None:
                    event_queue.put({
                        "events": [],
                        "offset": {
                            "log_name": log_name,
                            "file_path": str(file_path),
                            "log_generation": log_generation,
                            "byte_position": position,
                            "file_size": 0,
                            "modified_time": None,
                            "last_checked_at": utc_now_iso(),
                            "is_caught_up": 1,
                        },
                    })
                    last_reported_position = position
                    last_reported_size = 0
                stop_event.wait(POLL_INTERVAL_SECONDS)
                continue

            file_stat = file_path.stat()
            if file_stat.st_size < position:
                print(f"[!] Detected truncation/rotation for {log_name}; resetting position")
                log_generation += 1
                position = 0
                headers = read_zeek_headers(file_path)

            event_records: List[Dict[str, Any]] = []
            with file_path.open("r", encoding="utf-8", errors="replace") as log_file:
                log_file.seek(position)

                while True:
                    line_offset = log_file.tell()
                    line = log_file.readline()
                    if not line:
                        break

                    line = line.rstrip("\n")
                    if not line:
                        continue

                    if line.startswith("#"):
                        if line.startswith("#fields"):
                            headers["fields"] = line.split("\t")[1:]
                        elif line.startswith("#types"):
                            headers["types"] = line.split("\t")[1:]
                        continue

                    if headers["fields"] is None:
                        print(f"[!] Cannot parse {log_type} yet: missing #fields")
                        continue

                    event = parse_zeek_data_line(
                        line=line,
                        fields=headers["fields"],
                        types=headers["types"],
                        log_type=log_type,
                    )
                    if event is not None:
                        event_records.append({
                            "log_name": log_name,
                            "log_generation": log_generation,
                            "file_offset": line_offset,
                            "event": event,
                        })

                new_position = log_file.tell()

            file_stat = file_path.stat()
            is_caught_up = new_position >= file_stat.st_size
            with status_lock:
                runtime_status[log_name] = {
                    **runtime_status.get(log_name, {}),
                    "observed_file_size": file_stat.st_size,
                    "observed_generation": log_generation,
                }

            state_changed = (
                new_position != last_reported_position
                or file_stat.st_size != last_reported_size
                or file_stat.st_mtime != last_reported_modified_time
            )
            if event_records or state_changed:
                event_queue.put({
                    "events": event_records,
                    "offset": {
                        "log_name": log_name,
                        "file_path": str(file_path),
                        "log_generation": log_generation,
                        "byte_position": new_position,
                        "file_size": file_stat.st_size,
                        "modified_time": file_stat.st_mtime,
                        "last_checked_at": utc_now_iso(),
                        "is_caught_up": int(is_caught_up),
                    },
                })
                last_reported_position = new_position
                last_reported_size = file_stat.st_size
                last_reported_modified_time = file_stat.st_mtime

            position = new_position
            stop_event.wait(POLL_INTERVAL_SECONDS)
    except Exception as exc:
        print(f"[!] Reader thread failed for {log_name}: {exc}")
        stop_event.set()


def save_checkpoint(
    connection: Any,
    event_queue: queue.Queue,
    status_lock: threading.Lock,
    runtime_status: Dict[str, Dict[str, Any]],
    total_events_inserted: int,
    min_event_ts_ingested: Optional[float],
    max_event_ts_ingested: Optional[float],
) -> None:
    with status_lock:
        all_logs_caught_up = len(runtime_status) == len(LOG_FILES) and all(
            status.get("committed_generation") == status.get("observed_generation")
            and status.get("byte_position", -1) >= status.get("observed_file_size", 0)
            for status in runtime_status.values()
        )

    writer_queue_empty = event_queue.empty()
    with connection:
        connection.execute(
            """
            INSERT INTO collector_checkpoints (
                created_at, all_logs_caught_up, writer_queue_empty,
                max_event_ts_ingested, min_event_ts_ingested,
                total_events_inserted
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                utc_now_iso(),
                int(all_logs_caught_up),
                int(writer_queue_empty),
                max_event_ts_ingested,
                min_event_ts_ingested,
                total_events_inserted,
            ),
        )
    print("[+] Collector checkpoint saved")


def writer_worker(
    event_queue: queue.Queue,
    stop_event: threading.Event,
    status_lock: threading.Lock,
    runtime_status: Dict[str, Dict[str, Any]],
) -> None:
    pending_messages: List[Dict[str, Any]] = []
    pending_event_count = 0
    last_flush = time.monotonic()
    last_checkpoint = time.monotonic()
    stopping = False

    connection = connect_db()
    existing_totals = connection.execute(
        "SELECT COUNT(*) AS total, MIN(ts) AS min_ts, MAX(ts) AS max_ts FROM raw_events"
    ).fetchone()
    total_events_inserted = int(existing_totals["total"])
    min_event_ts_ingested: Optional[float] = existing_totals["min_ts"]
    max_event_ts_ingested: Optional[float] = existing_totals["max_ts"]
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    export_file = OUTPUT_FILE.open("a", encoding="utf-8")

    try:
        while True:
            timeout = max(0.05, WRITER_FLUSH_SECONDS - (time.monotonic() - last_flush))
            try:
                message = event_queue.get(timeout=timeout)
                if message is WRITER_STOP:
                    stopping = True
                else:
                    pending_messages.append(message)
                    pending_event_count += len(message["events"])
            except queue.Empty:
                pass

            should_flush = pending_messages and (
                pending_event_count >= WRITER_BATCH_SIZE
                or time.monotonic() - last_flush >= WRITER_FLUSH_SECONDS
                or stopping
            )

            if should_flush:
                inserted_exports: List[Dict[str, Any]] = []
                latest_offsets: Dict[str, Dict[str, Any]] = {}

                with connection:
                    for pending_message in pending_messages:
                        for record in pending_message["events"]:
                            event = record["event"]
                            cursor = connection.execute(
                                """
                                INSERT OR IGNORE INTO raw_events (
                                    log_name, log_generation, file_offset, ts, uid,
                                    src_ip, src_port, dst_ip, dst_port, proto,
                                    service, event_json, inserted_at
                                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                                """,
                                (
                                    record["log_name"],
                                    record["log_generation"],
                                    record["file_offset"],
                                    event.get("ts"),
                                    event.get("uid"),
                                    event.get("id.orig_h"),
                                    event.get("id.orig_p"),
                                    event.get("id.resp_h"),
                                    event.get("id.resp_p"),
                                    event.get("proto"),
                                    event.get("service"),
                                    json_dumps(event),
                                    utc_now_iso(),
                                ),
                            )
                            if cursor.rowcount == 1:
                                inserted_exports.append(event)
                                event_ts = event.get("ts")
                                try:
                                    event_ts = float(event_ts)
                                except (TypeError, ValueError):
                                    event_ts = None
                                if event_ts is not None:
                                    min_event_ts_ingested = (
                                        event_ts if min_event_ts_ingested is None
                                        else min(min_event_ts_ingested, event_ts)
                                    )
                                    max_event_ts_ingested = (
                                        event_ts if max_event_ts_ingested is None
                                        else max(max_event_ts_ingested, event_ts)
                                    )

                        offset = pending_message["offset"]
                        latest_offsets[offset["log_name"]] = offset

                    for offset in latest_offsets.values():
                        connection.execute(
                            """
                            INSERT INTO collector_offsets (
                                log_name, file_path, log_generation, byte_position,
                                file_size, modified_time, last_checked_at, is_caught_up
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(log_name) DO UPDATE SET
                                file_path = excluded.file_path,
                                log_generation = excluded.log_generation,
                                byte_position = excluded.byte_position,
                                file_size = excluded.file_size,
                                modified_time = excluded.modified_time,
                                last_checked_at = excluded.last_checked_at,
                                is_caught_up = excluded.is_caught_up
                            """,
                            (
                                offset["log_name"], offset["file_path"],
                                offset["log_generation"], offset["byte_position"],
                                offset["file_size"], offset["modified_time"],
                                offset["last_checked_at"], offset["is_caught_up"],
                            ),
                        )

                for event in inserted_exports:
                    export_file.write(json.dumps(event, ensure_ascii=False) + "\n")
                export_file.flush()

                inserted_count = len(inserted_exports)
                total_events_inserted += inserted_count
                print(f"[+] Writer inserted {inserted_count} events into SQLite")

                with status_lock:
                    for offset in latest_offsets.values():
                        runtime_status.setdefault(offset["log_name"], {})
                        runtime_status[offset["log_name"]].update({
                            "byte_position": offset["byte_position"],
                            "committed_generation": offset["log_generation"],
                        })
                        print(
                            f"[+] Saved collector offset for {offset['log_name']} "
                            f"at position {offset['byte_position']}"
                        )

                pending_messages = []
                pending_event_count = 0
                last_flush = time.monotonic()

            if (
                not pending_messages
                and time.monotonic() - last_checkpoint >= CHECKPOINT_INTERVAL_SECONDS
            ):
                save_checkpoint(
                    connection, event_queue, status_lock, runtime_status,
                    total_events_inserted, min_event_ts_ingested, max_event_ts_ingested,
                )
                last_checkpoint = time.monotonic()

            if stopping and not pending_messages and event_queue.empty():
                save_checkpoint(
                    connection, event_queue, status_lock, runtime_status,
                    total_events_inserted, min_event_ts_ingested, max_event_ts_ingested,
                )
                break
    except Exception as exc:
        print(f"[!] Writer thread failed: {exc}")
        stop_event.set()
    finally:
        export_file.flush()
        export_file.close()
        connection.close()


def monitor_logs(read_existing_logs: bool = True) -> None:
    print("[+] Zeek Collector started")
    print(f"[+] Monitoring folder: {ZEEK_LOG_DIR}")
    print("[+] SQLite raw_events is the primary event store")
    print(f"[+] Compatibility export: {OUTPUT_FILE}")
    print("[+] Press CTRL+C to stop\n")

    init_db()
    event_queue: queue.Queue = queue.Queue()
    stop_event = threading.Event()
    status_lock = threading.Lock()
    runtime_status: Dict[str, Dict[str, Any]] = {}

    writer_thread = threading.Thread(
        target=writer_worker,
        args=(event_queue, stop_event, status_lock, runtime_status),
        name="collector-writer",
    )
    reader_threads = [
        threading.Thread(
            target=reader_worker,
            args=(
                log_name, read_existing_logs, event_queue, stop_event,
                status_lock, runtime_status,
            ),
            name=f"collector-reader-{log_name}",
        )
        for log_name in LOG_FILES
    ]

    writer_thread.start()
    for reader_thread in reader_threads:
        reader_thread.start()

    try:
        while not stop_event.wait(0.5):
            pass
    except KeyboardInterrupt:
        print("\n[+] Collector stop requested")
        stop_event.set()
    finally:
        for reader_thread in reader_threads:
            reader_thread.join()
        event_queue.put(WRITER_STOP)
        writer_thread.join()
        print("[+] Collector shutdown complete")


if __name__ == "__main__":
    read_existing_value = os.getenv("COLLECTOR_READ_EXISTING_LOGS", "true")
    read_existing_logs = read_existing_value.strip().lower() in {"1", "true", "yes", "y", "on"}
    monitor_logs(read_existing_logs=read_existing_logs)
