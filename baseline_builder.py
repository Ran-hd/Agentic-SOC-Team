import json
import math
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean
from typing import Any, Dict, List, Set, Tuple

from soc_db import connect_db, init_db, json_dumps, json_loads, utc_now_iso


# ==========================
# CONFIGURATION
# ==========================

PROJECT_DIR = Path(__file__).resolve().parent

BASELINE_OUTPUT_FILE = PROJECT_DIR / "device_baselines.json"

# A baseline should not be trusted immediately.
MIN_CLEAN_WINDOWS_USABLE = 12       # about 1 hour if windows are 5 minutes
MIN_CLEAN_WINDOWS_MATURE = 288      # about 24 hours if windows are 5 minutes

TOP_N_VALUES = 20


# ==========================
# BASIC HELPERS
# ==========================

def safe_int(value: Any) -> int:
    if value is None:
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def safe_float(value: Any) -> float:
    if value is None:
        return 0.0
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def datetime_from_ts(ts: float) -> str:
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_window_id(window_id: str) -> Tuple[int, int]:
    start_text, end_text = window_id.split("-", 1)
    return int(float(start_text)), int(float(end_text))


def window_ids_for_event(ts: float, window_size: int, window_step: int) -> List[str]:
    """
    Returns the detector window id(s) containing this event.

    Current detector mode is non-overlapping, so this normally returns one id.
    If you later use overlapping windows, this can return multiple ids.
    """

    if window_size <= 0 or window_step <= 0:
        raise ValueError("window_size and window_step must be positive")

    latest_possible_start = math.floor(ts / window_step) * window_step
    starts = []

    start = latest_possible_start
    while start + window_size > ts and start >= 0:
        if start <= ts < start + window_size:
            starts.append(int(start))

        # In non-overlapping mode, one match is enough.
        if window_step >= window_size:
            break

        start -= window_step

    return [f"{start}-{start + window_size}" for start in sorted(starts)]


def top_counter(counter: Counter, limit: int = TOP_N_VALUES) -> List[Dict[str, Any]]:
    return [
        {"value": value, "count": count}
        for value, count in counter.most_common(limit)
    ]


def percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0

    sorted_values = sorted(values)
    index = (len(sorted_values) - 1) * pct
    lower = math.floor(index)
    upper = math.ceil(index)

    if lower == upper:
        return sorted_values[int(index)]

    weight = index - lower
    return sorted_values[lower] * (1 - weight) + sorted_values[upper] * weight


def metric_stats(values: List[float]) -> Dict[str, Any]:
    if not values:
        return {"avg": 0, "min": 0, "max": 0, "p95": 0}

    return {
        "avg": round(mean(values), 2),
        "min": min(values),
        "max": max(values),
        "p95": round(percentile(values, 0.95), 2),
    }


# ==========================
# READ DETECTOR CONTEXT FROM SQLITE
# ==========================

def load_detector_context(connection: Any) -> Dict[str, Any]:
    """
    Loads finalized detector windows and alerted node/window pairs from SQLite.
    """

    window_size = 300
    window_step = 300
    alerted_nodes_by_window: Dict[str, Set[str]] = defaultdict(set)
    alert_windows_without_node: Set[str] = set()
    window_summaries: Dict[str, Dict[str, Any]] = {}
    finalized_window_ids: Set[str] = set()
    alert_exclusions: List[Dict[str, Any]] = []

    window_rows = connection.execute(
        """
        SELECT window_id, window_start_ts, window_end_ts, summary_json
        FROM detector_windows
        WHERE status = 'finalized'
        ORDER BY window_start_ts
        """
    ).fetchall()
    for row in window_rows:
        window_id = row["window_id"]
        finalized_window_ids.add(window_id)
        summary = json_loads(row["summary_json"], default={})
        window_summaries[window_id] = summary if isinstance(summary, dict) else {}

    alert_rows = connection.execute(
        """
        SELECT
            alerts.node,
            alerts.window_id,
            detector_windows.window_start_ts,
            detector_windows.window_end_ts
        FROM alerts
        JOIN detector_windows ON detector_windows.window_id = alerts.window_id
        WHERE detector_windows.status = 'finalized'
        ORDER BY detector_windows.window_start_ts, alerts.node
        """
    ).fetchall()
    for row in alert_rows:
        window_id = row["window_id"]
        node = row["node"]
        if node:
            alerted_nodes_by_window[window_id].add(node)
            alert_exclusions.append({
                "node": node,
                "window_id": window_id,
                "window_start_ts": row["window_start_ts"],
                "window_end_ts": row["window_end_ts"],
            })
        else:
            alert_windows_without_node.add(window_id)

    return {
        "window_size": window_size,
        "window_step": window_step,
        "detector_summary": {
            "detector": "networkx_graph_detector_v2_windowed_edge_aware",
            "total_windows": len(finalized_window_ids),
            "total_alerts": len(alert_rows),
        },
        "finalized_window_ids": finalized_window_ids,
        "alerted_nodes_by_window": alerted_nodes_by_window,
        "alert_windows_without_node": alert_windows_without_node,
        "alert_exclusions": alert_exclusions,
        "window_summaries": window_summaries,
    }


# ==========================
# WINDOW OBSERVATIONS
# ==========================

def new_observation(ip: str, window_id: str) -> Dict[str, Any]:
    window_start, window_end = parse_window_id(window_id)

    return {
        "ip": ip,
        "window_id": window_id,
        "window_start_ts": window_start,
        "window_end_ts": window_end,
        "window_start": datetime_from_ts(window_start),
        "window_end": datetime_from_ts(window_end),

        "first_seen_ts": None,
        "last_seen_ts": None,

        # Source/originator behavior
        "outgoing_events": 0,
        "outgoing_connections": 0,
        "destinations": set(),
        "destination_ports": set(),
        "protocols": set(),
        "services": set(),
        "bytes_sent": 0,
        "bytes_received": 0,

        # DNS source behavior
        "dns_queries": 0,
        "failed_dns_queries": 0,
        "domains": set(),

        # HTTP source behavior
        "http_requests": 0,
        "http_hosts": set(),
        "http_methods": set(),
        "user_agents": set(),

        # Destination/responder behavior
        "incoming_events": 0,
        "incoming_connections": 0,
        "incoming_sources": set(),
        "listening_or_destination_ports": set(),
        "bytes_received_as_responder": 0,
        "bytes_sent_as_responder": 0,
    }


def update_seen_times(observation: Dict[str, Any], ts: float) -> None:
    if observation["first_seen_ts"] is None or ts < observation["first_seen_ts"]:
        observation["first_seen_ts"] = ts
    if observation["last_seen_ts"] is None or ts > observation["last_seen_ts"]:
        observation["last_seen_ts"] = ts


def update_source_observation(observation: Dict[str, Any], event: Dict[str, Any]) -> None:
    ts = safe_float(event.get("ts"))
    dst_ip = event.get("id.resp_h")
    dst_port = event.get("id.resp_p")
    proto = event.get("proto")
    service = event.get("service")
    log_type = event.get("log_type")

    update_seen_times(observation, ts)
    observation["outgoing_events"] += 1

    if dst_ip:
        observation["destinations"].add(dst_ip)
    if dst_port is not None:
        observation["destination_ports"].add(dst_port)
    if proto:
        observation["protocols"].add(proto)
    if service:
        observation["services"].add(service)

    if log_type == "conn":
        observation["outgoing_connections"] += 1
        observation["bytes_sent"] += safe_int(event.get("orig_bytes"))
        observation["bytes_received"] += safe_int(event.get("resp_bytes"))

    elif log_type == "dns":
        observation["dns_queries"] += 1
        query = event.get("query")
        if query:
            observation["domains"].add(query)
        rcode_name = event.get("rcode_name")
        if rcode_name and rcode_name != "NOERROR":
            observation["failed_dns_queries"] += 1

    elif log_type == "http":
        observation["http_requests"] += 1
        host = event.get("host")
        method = event.get("method")
        user_agent = event.get("user_agent")

        if host:
            observation["http_hosts"].add(host)
        if method:
            observation["http_methods"].add(method)
        if user_agent:
            observation["user_agents"].add(user_agent)


def update_destination_observation(observation: Dict[str, Any], event: Dict[str, Any]) -> None:
    ts = safe_float(event.get("ts"))
    src_ip = event.get("id.orig_h")
    dst_port = event.get("id.resp_p")
    log_type = event.get("log_type")

    update_seen_times(observation, ts)
    observation["incoming_events"] += 1

    if src_ip:
        observation["incoming_sources"].add(src_ip)
    if dst_port is not None:
        observation["listening_or_destination_ports"].add(dst_port)

    if log_type == "conn":
        observation["incoming_connections"] += 1
        # From destination point of view:
        # orig_bytes are bytes received from the source.
        # resp_bytes are bytes sent back to the source.
        observation["bytes_received_as_responder"] += safe_int(event.get("orig_bytes"))
        observation["bytes_sent_as_responder"] += safe_int(event.get("resp_bytes"))


def build_clean_window_observations(
    connection: Any,
    detector_context: Dict[str, Any],
) -> Tuple[Dict[Tuple[str, str], Dict[str, Any]], Dict[str, int]]:
    window_size = detector_context["window_size"]
    window_step = detector_context["window_step"]
    alerted_nodes_by_window = detector_context["alerted_nodes_by_window"]
    alert_windows_without_node = detector_context["alert_windows_without_node"]
    finalized_window_ids = detector_context["finalized_window_ids"]

    observations: Dict[Tuple[str, str], Dict[str, Any]] = {}

    stats = {
        "events_read": 0,
        "events_used_for_baseline": 0,
        "events_skipped_missing_timestamp": 0,
        "events_skipped_outside_finalized_windows": 0,
        "events_skipped_alert_window_without_node": 0,
        "events_skipped_related_to_alerted_node": 0,
    }

    rows = connection.execute(
        "SELECT event_json FROM raw_events ORDER BY id"
    )
    for row in rows:
        stats["events_read"] += 1
        event = json_loads(row["event_json"])
        if not isinstance(event, dict):
            print("[!] Skipped invalid event_json row in raw_events")
            continue

        ts_raw = event.get("ts")
        if ts_raw is None:
            stats["events_skipped_missing_timestamp"] += 1
            continue

        ts = safe_float(ts_raw)
        src_ip = event.get("id.orig_h")
        dst_ip = event.get("id.resp_h")

        if not src_ip and not dst_ip:
            continue

        for window_id in window_ids_for_event(ts, window_size, window_step):
            if window_id not in finalized_window_ids:
                stats["events_skipped_outside_finalized_windows"] += 1
                continue

            if window_id in alert_windows_without_node:
                stats["events_skipped_alert_window_without_node"] += 1
                continue

            alerted_nodes = alerted_nodes_by_window.get(window_id, set())

            # Do not let suspicious windows poison the baseline for that IP.
            # If either endpoint is the alerted node in that same window, skip the event.
            if src_ip in alerted_nodes or dst_ip in alerted_nodes:
                stats["events_skipped_related_to_alerted_node"] += 1
                continue

            if src_ip:
                key = (src_ip, window_id)
                if key not in observations:
                    observations[key] = new_observation(src_ip, window_id)
                update_source_observation(observations[key], event)

            if dst_ip:
                key = (dst_ip, window_id)
                if key not in observations:
                    observations[key] = new_observation(dst_ip, window_id)
                update_destination_observation(observations[key], event)

            stats["events_used_for_baseline"] += 1

    return observations, stats


# ==========================
# BASELINE CREATION
# ==========================

def baseline_status(clean_windows_observed: int) -> str:
    if clean_windows_observed < MIN_CLEAN_WINDOWS_USABLE:
        return "learning"
    if clean_windows_observed < MIN_CLEAN_WINDOWS_MATURE:
        return "usable_limited"
    return "mature"


def baseline_confidence(clean_windows_observed: int) -> str:
    if clean_windows_observed < MIN_CLEAN_WINDOWS_USABLE:
        return "low"
    if clean_windows_observed < MIN_CLEAN_WINDOWS_MATURE:
        return "medium"
    return "high"


def build_device_baselines(
    observations: Dict[Tuple[str, str], Dict[str, Any]],
    detector_context: Dict[str, Any],
    build_stats: Dict[str, int],
) -> Dict[str, Any]:
    observations_by_ip: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    for (ip, _window_id), observation in observations.items():
        observations_by_ip[ip].append(observation)

    devices: Dict[str, Any] = {}

    for ip, ip_observations in sorted(observations_by_ip.items()):
        clean_windows = len(ip_observations)

        counters = {
            "destinations": Counter(),
            "incoming_sources": Counter(),
            "destination_ports": Counter(),
            "listening_or_destination_ports": Counter(),
            "protocols": Counter(),
            "services": Counter(),
            "domains": Counter(),
            "http_hosts": Counter(),
            "http_methods": Counter(),
            "user_agents": Counter(),
        }

        metric_samples: Dict[str, List[float]] = defaultdict(list)
        first_seen_values = []
        last_seen_values = []

        for obs in ip_observations:
            if obs["first_seen_ts"] is not None:
                first_seen_values.append(obs["first_seen_ts"])
            if obs["last_seen_ts"] is not None:
                last_seen_values.append(obs["last_seen_ts"])

            counters["destinations"].update(obs["destinations"])
            counters["incoming_sources"].update(obs["incoming_sources"])
            counters["destination_ports"].update(str(port) for port in obs["destination_ports"])
            counters["listening_or_destination_ports"].update(str(port) for port in obs["listening_or_destination_ports"])
            counters["protocols"].update(obs["protocols"])
            counters["services"].update(obs["services"])
            counters["domains"].update(obs["domains"])
            counters["http_hosts"].update(obs["http_hosts"])
            counters["http_methods"].update(obs["http_methods"])
            counters["user_agents"].update(obs["user_agents"])

            metric_samples["outgoing_events_per_window"].append(obs["outgoing_events"])
            metric_samples["incoming_events_per_window"].append(obs["incoming_events"])
            metric_samples["outgoing_connections_per_window"].append(obs["outgoing_connections"])
            metric_samples["incoming_connections_per_window"].append(obs["incoming_connections"])
            metric_samples["unique_destinations_per_window"].append(len(obs["destinations"]))
            metric_samples["unique_incoming_sources_per_window"].append(len(obs["incoming_sources"]))
            metric_samples["unique_destination_ports_per_window"].append(len(obs["destination_ports"]))
            metric_samples["unique_listening_or_destination_ports_per_window"].append(len(obs["listening_or_destination_ports"]))
            metric_samples["unique_protocols_per_window"].append(len(obs["protocols"]))
            metric_samples["dns_queries_per_window"].append(obs["dns_queries"])
            metric_samples["unique_domains_per_window"].append(len(obs["domains"]))
            metric_samples["failed_dns_queries_per_window"].append(obs["failed_dns_queries"])
            metric_samples["http_requests_per_window"].append(obs["http_requests"])
            metric_samples["unique_http_hosts_per_window"].append(len(obs["http_hosts"]))
            metric_samples["bytes_sent_per_window"].append(obs["bytes_sent"])
            metric_samples["bytes_received_per_window"].append(obs["bytes_received"])
            metric_samples["bytes_received_as_responder_per_window"].append(obs["bytes_received_as_responder"])
            metric_samples["bytes_sent_as_responder_per_window"].append(obs["bytes_sent_as_responder"])

        devices[ip] = {
            "ip": ip,
            "baseline_status": baseline_status(clean_windows),
            "baseline_confidence": baseline_confidence(clean_windows),
            "clean_windows_observed": clean_windows,
            "min_clean_windows_usable": MIN_CLEAN_WINDOWS_USABLE,
            "min_clean_windows_mature": MIN_CLEAN_WINDOWS_MATURE,
            "first_seen": datetime_from_ts(min(first_seen_values)) if first_seen_values else None,
            "last_seen": datetime_from_ts(max(last_seen_values)) if last_seen_values else None,

            "normal_activity_summary": {
                "common_destinations": top_counter(counters["destinations"]),
                "common_incoming_sources": top_counter(counters["incoming_sources"]),
                "common_destination_ports": top_counter(counters["destination_ports"]),
                "common_listening_or_destination_ports": top_counter(counters["listening_or_destination_ports"]),
                "common_protocols": top_counter(counters["protocols"]),
                "common_services": top_counter(counters["services"]),
                "common_dns_domains": top_counter(counters["domains"]),
                "common_http_hosts": top_counter(counters["http_hosts"]),
                "common_http_methods": top_counter(counters["http_methods"]),
                "common_user_agents": top_counter(counters["user_agents"]),
            },

            "per_window_statistics": {
                metric: metric_stats(values)
                for metric, values in sorted(metric_samples.items())
            },

            "baseline_usage_note": (
                "Use this baseline as strong comparison only when baseline_status is mature. "
                "If status is learning or usable_limited, the Baseline LLM should mention lower confidence."
            ),
        }

    return {
        "type": "device_baselines",
        "created_at": now_utc(),
        "source_database": {
            "database_file": "soc_events.db",
            "event_table": "raw_events",
            "window_table": "detector_windows",
            "alert_table": "alerts",
        },
        "windowing": {
            "window_size_seconds": detector_context["window_size"],
            "window_step_seconds": detector_context["window_step"],
            "is_overlapping": detector_context["window_step"] < detector_context["window_size"],
        },
        "learning_policy": {
            "uses_only_clean_behavior": True,
            "exclusion_rule": (
                "If an alert exists for a node in a window, events involving that node "
                "inside that same window are excluded from baseline learning."
            ),
            "min_clean_windows_usable": MIN_CLEAN_WINDOWS_USABLE,
            "min_clean_windows_mature": MIN_CLEAN_WINDOWS_MATURE,
        },
        "detector_summary": {
            "detector": detector_context.get("detector_summary", {}).get("detector"),
            "total_windows": detector_context.get("detector_summary", {}).get("total_windows"),
            "total_alerts": detector_context.get("detector_summary", {}).get("total_alerts"),
        },
        "build_stats": {
            **build_stats,
            "device_count": len(devices),
            "alerted_node_windows_excluded": sum(
                len(nodes) for nodes in detector_context["alerted_nodes_by_window"].values()
            ),
        },
        "devices": devices,
    }


def save_baseline(baseline: Dict[str, Any], output_file: Path) -> None:
    output_file.parent.mkdir(parents=True, exist_ok=True)
    with output_file.open("w", encoding="utf-8") as file:
        json.dump(baseline, file, indent=2, ensure_ascii=False)
        file.write("\n")


def save_baselines_to_sqlite(connection: Any, baseline: Dict[str, Any]) -> None:
    updated_at = utc_now_iso()
    with connection:
        for node, device_baseline in baseline["devices"].items():
            connection.execute(
                """
                INSERT INTO device_baselines (
                    node, baseline_status, baseline_confidence,
                    baseline_json, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(node) DO UPDATE SET
                    baseline_status = excluded.baseline_status,
                    baseline_confidence = excluded.baseline_confidence,
                    baseline_json = excluded.baseline_json,
                    updated_at = excluded.updated_at
                """,
                (
                    node,
                    device_baseline["baseline_status"],
                    device_baseline["baseline_confidence"],
                    json_dumps(device_baseline),
                    updated_at,
                ),
            )


# ==========================
# MAIN
# ==========================

def main() -> None:
    print("[+] Starting baseline builder")
    print("[+] Reading finalized windows, alerts, and raw events from SQLite")
    print(f"[+] Compatibility JSON export: {BASELINE_OUTPUT_FILE}")
    print()

    init_db()
    connection = connect_db()
    detector_context = load_detector_context(connection)

    observations, build_stats = build_clean_window_observations(
        connection=connection,
        detector_context=detector_context,
    )

    baseline = build_device_baselines(
        observations=observations,
        detector_context=detector_context,
        build_stats=build_stats,
    )

    save_baselines_to_sqlite(connection, baseline)
    save_baseline(baseline, BASELINE_OUTPUT_FILE)
    connection.close()

    print("[+] Baseline build finished")
    print(f"[+] Finalized windows read: {detector_context['detector_summary']['total_windows']}")
    print(f"[+] Alerts read: {detector_context['detector_summary']['total_alerts']}")
    print(f"[+] Alerted node/window exclusions: {len(detector_context['alert_exclusions'])}")
    print(f"[+] Raw events read: {build_stats['events_read']}")
    print(f"[+] Events used for baseline: {build_stats['events_used_for_baseline']}")
    print(f"[+] Events skipped because related to alerted nodes: {build_stats['events_skipped_related_to_alerted_node']}")
    print(f"[+] Devices with baseline: {baseline['build_stats']['device_count']}")
    print("[+] SQLite device_baselines table updated")
    print(f"[+] JSON export written to: {BASELINE_OUTPUT_FILE}")


if __name__ == "__main__":
    main()
