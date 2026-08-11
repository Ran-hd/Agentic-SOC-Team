import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Optional


PROJECT_DIR = Path(__file__).resolve().parent
DATABASE_FILE = PROJECT_DIR / "soc_events.db"


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS raw_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    log_name TEXT NOT NULL,
    log_generation INTEGER NOT NULL DEFAULT 0,
    file_offset INTEGER NOT NULL,
    ts REAL,
    uid TEXT,
    src_ip TEXT,
    src_port INTEGER,
    dst_ip TEXT,
    dst_port INTEGER,
    proto TEXT,
    service TEXT,
    event_json TEXT NOT NULL,
    inserted_at TEXT NOT NULL,
    is_late INTEGER NOT NULL DEFAULT 0,
    UNIQUE(log_name, log_generation, file_offset)
);

CREATE INDEX IF NOT EXISTS idx_raw_events_ts ON raw_events(ts);
CREATE INDEX IF NOT EXISTS idx_raw_events_log_ts ON raw_events(log_name, ts);
CREATE INDEX IF NOT EXISTS idx_raw_events_src_ts ON raw_events(src_ip, ts);
CREATE INDEX IF NOT EXISTS idx_raw_events_dst_ts ON raw_events(dst_ip, ts);
CREATE INDEX IF NOT EXISTS idx_raw_events_uid ON raw_events(uid);

CREATE TABLE IF NOT EXISTS collector_offsets (
    log_name TEXT PRIMARY KEY,
    file_path TEXT NOT NULL,
    log_generation INTEGER NOT NULL DEFAULT 0,
    byte_position INTEGER NOT NULL DEFAULT 0,
    file_size INTEGER NOT NULL DEFAULT 0,
    modified_time REAL,
    last_checked_at TEXT,
    is_caught_up INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS collector_checkpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    all_logs_caught_up INTEGER NOT NULL,
    writer_queue_empty INTEGER NOT NULL,
    max_event_ts_ingested REAL,
    min_event_ts_ingested REAL,
    total_events_inserted INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS detector_windows (
    window_id TEXT PRIMARY KEY,
    window_start_ts REAL NOT NULL,
    window_end_ts REAL NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    finalized_at TEXT,
    event_count INTEGER NOT NULL DEFAULT 0,
    alert_count INTEGER NOT NULL DEFAULT 0,
    suppressed_repeat_count INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_detector_windows_status_end
ON detector_windows(status, window_end_ts);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    window_id TEXT NOT NULL,
    node TEXT NOT NULL,
    priority_score INTEGER,
    is_suppressed_repeat INTEGER NOT NULL DEFAULT 0,
    alert_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    processed_by_manager INTEGER NOT NULL DEFAULT 0,
    processed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_processed
ON alerts(processed_by_manager, created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_window ON alerts(window_id);

CREATE TABLE IF NOT EXISTS device_baselines (
    node TEXT PRIMARY KEY,
    baseline_status TEXT,
    baseline_confidence TEXT,
    baseline_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS baseline_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL,
    node TEXT,
    finding_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(alert_id)
);

CREATE TABLE IF NOT EXISTS knowledge_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL,
    node TEXT,
    finding_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(alert_id)
);

CREATE TABLE IF NOT EXISTS decision_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL,
    node TEXT,
    final_verdict TEXT,
    severity TEXT,
    confidence TEXT,
    decision_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(alert_id)
);

CREATE TABLE IF NOT EXISTS response_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL,
    action_type TEXT,
    target_type TEXT,
    target_value TEXT,
    executed INTEGER NOT NULL DEFAULT 0,
    dry_run INTEGER NOT NULL DEFAULT 1,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL,
    report_path TEXT,
    notification_path TEXT,
    report_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(alert_id)
);

CREATE TABLE IF NOT EXISTS manager_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def json_loads(value: Optional[str], default: Any = None) -> Any:
    if value is None:
        return default

    try:
        return json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return default


def connect_db(database_file: Path = DATABASE_FILE) -> sqlite3.Connection:
    database_file.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(database_file), timeout=30.0)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL;")
    connection.execute("PRAGMA foreign_keys=ON;")
    return connection


def init_db(database_file: Path = DATABASE_FILE) -> None:
    with connect_db(database_file) as connection:
        connection.executescript(SCHEMA_SQL)


def fetch_one(
    connection: sqlite3.Connection,
    query: str,
    parameters: tuple = (),
) -> Optional[sqlite3.Row]:
    return connection.execute(query, parameters).fetchone()


def fetch_all(
    connection: sqlite3.Connection,
    query: str,
    parameters: tuple = (),
) -> List[sqlite3.Row]:
    return connection.execute(query, parameters).fetchall()


if __name__ == "__main__":
    init_db()
    print(f"[+] SQLite SOC database initialized successfully: {DATABASE_FILE}")
