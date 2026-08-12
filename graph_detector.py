import json
import math
from pathlib import Path
from typing import Any, Dict, List, Optional

import networkx as nx
import matplotlib.pyplot as plt

from soc_db import connect_db, init_db, json_dumps, json_loads, utc_now_iso


# ==========================
# CONFIGURATION
# ==========================

PROJECT_DIR = Path(__file__).resolve().parent
DETECTOR_CONFIG_FILE = PROJECT_DIR / "detector_config.json"

OUTPUT_FILE = PROJECT_DIR / "graph_findings.jsonl"
ALERT_HISTORY_FILE = PROJECT_DIR / "alert_history.jsonl"
GRAPH_IMAGE_FILE = PROJECT_DIR / "network_graph.png"

# Current detector behavior:
# - Analyze traffic in 5-minute windows.
# - By default this is NOT overlapping yet.
# - Later the UI can expose these values to the user.
def load_detector_config() -> Dict[str, Any]:
    if not DETECTOR_CONFIG_FILE.exists():
        return {}
    try:
        data = json.loads(DETECTOR_CONFIG_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        print(f"[!] Could not read {DETECTOR_CONFIG_FILE.name}; using detector defaults.")
        return {}


DETECTOR_CONFIG = load_detector_config()
WINDOW_SIZE_SECONDS = max(1, int(DETECTOR_CONFIG.get("window_size_seconds", 5 * 60)))
WINDOW_MODE = str(DETECTOR_CONFIG.get("window_mode", "non_overlapping"))
WINDOW_STEP_SECONDS = max(1, int(DETECTOR_CONFIG.get("window_step_seconds", WINDOW_SIZE_SECONDS)))

ALERT_HISTORY_HOURS = max(1, int(DETECTOR_CONFIG.get("alert_history_hours", 24)))
TOP_EDGE_LIMIT = 10

# ---------------------------------------------------------------
# NOISE CONTROL
# ---------------------------------------------------------------
# An alert is only emitted if the total priority score reaches this value.
# 3  = any single meaningful trigger alerts (current behavior).
# 6  = at least two independent signals must agree (much quieter).
MIN_PRIORITY_SCORE_TO_ALERT = max(0, int(DETECTOR_CONFIG.get("min_priority_score_to_alert", 3)))

# If the same node produces the same combination of triggers again within this
# many seconds, the repeat is counted but not emitted again.
# This is what stops one long-running behavior from producing an alert every
# single window for hours, and it is also what keeps overlapping windows
# (step < size) from multiplying every alert by 5.
# Set to 0 to disable suppression.
SUPPRESS_REPEAT_SECONDS = max(0, int(DETECTOR_CONFIG.get("suppress_repeat_seconds", 60 * 60)))

# ---------------------------------------------------------------
# NETWORK CONTEXT
# ---------------------------------------------------------------
# Internal infrastructure that every host is *supposed* to hammer.
# Edit these for the network you are monitoring.
DEFAULT_LOCAL_DNS_RESOLVERS = {
    "192.168.1.1",
    "10.0.2.3",
}
LOCAL_DNS_RESOLVERS = set(DETECTOR_CONFIG.get("local_dns_resolvers", DEFAULT_LOCAL_DNS_RESOLVERS))

# Gateways, proxies, resolvers, DCs. Volume rules that ask
# "why is everyone talking to this node?" are skipped for these.
DEFAULT_INFRASTRUCTURE_NODES = DEFAULT_LOCAL_DNS_RESOLVERS | {
    "192.168.1.1",
    "10.0.2.2",
}
INFRASTRUCTURE_NODES = set(DETECTOR_CONFIG.get("infrastructure_nodes", DEFAULT_INFRASTRUCTURE_NODES)) | set(LOCAL_DNS_RESOLVERS)

DNS_PORTS = {53, 5353, 853}

# ---------------------------------------------------------------
# THRESHOLDS
# ---------------------------------------------------------------
# Thresholds decide if something is suspicious enough to hand off for review.
# The score is only a priority score. It does NOT decide severity.
#
# All values below are calibrated for ONE 5-MINUTE WINDOW and are scaled
# automatically if WINDOW_SIZE_SECONDS changes (see WINDOW_SCALE).
#
# Calibration note: the numbers were raised after a benign 12-hour capture of a
# single workstation, where the observed per-window maximum was
#   weighted_out_degree 95, out_degree 10, unique_ports 4, dns_queries 25,
#   unique_domains 6, failed_dns 8, edge weight to the resolver 60.
# The old values (50 / 20 / 10 / 5) sat *below* normal desktop behavior, which
# is why almost every window alerted. Thresholds now sit roughly 2-3x above the
# observed benign ceiling, so they mark genuinely unusual bursts instead.
BASE_THRESHOLDS = {
    # Whole-node graph behavior
    "out_degree": 40,             # benign max 10; a host scan blows past this
    "weighted_out_degree": 250,   # benign max 95
    "in_degree": 40,
    "weighted_in_degree": 250,    # benign max 60

    # Whole-node behavior
    "unique_ports": 20,           # benign max 4; port scanning is far higher
    "protocols_count": 4,         # tcp/udp/icmp = 3 is normal, weak signal
    "dns_queries": 150,           # benign max 25, but browsing bursts to ~100
    "unique_domains": 60,         # benign max 6, browsing can reach ~40
    "failed_dns_queries": 20,     # see failed_dns_ratio below
    "http_requests": 200,
    "unique_http_hosts": 40,
    "unique_user_agents": 6,
    "total_bytes_sent": 20_000_000,
    "total_bytes_received": 500_000_000,

    # Per-edge behavior: source -> destination
    "edge_weight": 200,           # benign max 60 (host -> local resolver)
    "edge_unique_ports": 10,
    "edge_bytes_sent": 10_000_000,
    "edge_bytes_received": 200_000_000,
    "edge_dns_queries": 150,
    "edge_unique_domains": 50,
    "edge_failed_dns_queries": 20,
    "edge_http_requests": 150,
    "edge_unique_http_hosts": 25,
    "edge_unique_user_agents": 4,
}

# Failed DNS as a raw count is a bad rule: NXDOMAIN is completely normal
# (typo'd names, search-domain suffixes, captive portal checks, IPv6 lookups).
# A DGA or DNS tunnel stands out by RATIO, not by count. So a failed-DNS
# trigger now needs all three: enough queries to be meaningful, more failures
# than the count threshold, AND a failure rate above this ratio.
# Benign capture peaked at 8 failures out of 24 queries = 0.33.
FAILED_DNS_MIN_QUERIES = 15
FAILED_DNS_RATIO = 0.5

# Count and byte thresholds describe a 5-minute window. If the window size
# changes, scale them so the detector keeps the same sensitivity.
BASELINE_WINDOW_SECONDS = 5 * 60
WINDOW_SCALE = WINDOW_SIZE_SECONDS / BASELINE_WINDOW_SECONDS

# Thresholds that are structural, not volumetric, and should not be scaled.
UNSCALED_THRESHOLDS = {"protocols_count", "unique_user_agents", "edge_unique_user_agents"}

THRESHOLDS = {
    key: value if key in UNSCALED_THRESHOLDS else max(1, int(round(value * WINDOW_SCALE)))
    for key, value in BASE_THRESHOLDS.items()
}

# These numbers only help order/prioritize alerts for the review stage.
# They are not a final maliciousness decision.
PRIORITY_POINTS = {
    "graph": 3,
    "ports_protocols": 2,
    "dns": 3,
    "http": 2,
    "data_volume": 4,
    "edge": 3,
    "weak": 1,   # signals too generic to justify an alert on their own
}


# ==========================
# NETWORK CONTEXT HELPERS
# ==========================

def is_private_ip(ip: str) -> bool:
    """
    True for RFC1918 / link-local / loopback addresses.
    Used to tell 'internal infrastructure' apart from 'the internet'.
    """

    import ipaddress

    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False

    return address.is_private or address.is_loopback or address.is_link_local


def is_infrastructure_node(node: str) -> bool:
    """
    Infrastructure is expected to have a lot of traffic pointed at it.
    Counting that as anomalous just produces a permanent alert.
    """

    return node in INFRASTRUCTURE_NODES


def is_local_dns_edge(target: str, edge_data: Dict[str, Any]) -> bool:
    """
    True when an edge is a host talking DNS to the internal resolver.

    Every workstation sends hundreds of queries a day to its resolver, so the
    plain volume rules (edge weight, DNS query count) are meaningless here and
    fire constantly. The DGA / tunnelling signals on the same edge
    (failure ratio, unique domain count) stay switched on.

    DNS to a resolver *outside* the network is NOT exempt: that is itself
    worth looking at.
    """

    if not is_private_ip(target):
        return False

    if target in LOCAL_DNS_RESOLVERS:
        return True

    ports = edge_data.get("ports", set())
    if not ports:
        return False

    return bool(ports) and set(ports).issubset(DNS_PORTS)


# ==========================
# READ SQLITE EVENTS
# ==========================

def get_latest_safe_event_ts(connection: Any) -> Optional[float]:
    row = connection.execute(
        """
        SELECT max_event_ts_ingested
        FROM collector_checkpoints
        WHERE all_logs_caught_up = 1
          AND writer_queue_empty = 1
          AND max_event_ts_ingested IS NOT NULL
        ORDER BY id DESC
        LIMIT 1
        """
    ).fetchone()
    return float(row["max_event_ts_ingested"]) if row is not None else None


def find_unfinalized_windows(connection: Any) -> List[Dict[str, Any]]:
    rows = connection.execute(
        """
        WITH event_windows AS (
            SELECT DISTINCT
                CAST(ts / ? AS INTEGER) * ? AS window_start_ts
            FROM raw_events
            WHERE ts IS NOT NULL
        )
        SELECT event_windows.window_start_ts
        FROM event_windows
        LEFT JOIN detector_windows
          ON detector_windows.window_id = (
              CAST(event_windows.window_start_ts AS INTEGER)
              || '-'
              || CAST(event_windows.window_start_ts + ? AS INTEGER)
          )
        WHERE detector_windows.window_id IS NULL
           OR detector_windows.status != 'finalized'
        ORDER BY event_windows.window_start_ts
        """,
        (WINDOW_STEP_SECONDS, WINDOW_STEP_SECONDS, WINDOW_SIZE_SECONDS),
    ).fetchall()

    windows = []
    for row in rows:
        window_start = float(row["window_start_ts"])
        window_end = window_start + WINDOW_SIZE_SECONDS
        windows.append({
            "window_id": f"{int(window_start)}-{int(window_end)}",
            "window_start_ts": window_start,
            "window_end_ts": window_end,
        })
    return windows


def load_database_window_events(
    connection: Any,
    window_start_ts: float,
    window_end_ts: float,
) -> List[Dict[str, Any]]:
    rows = connection.execute(
        """
        SELECT event_json
        FROM raw_events
        WHERE ts >= ? AND ts < ?
        ORDER BY ts, id
        """,
        (window_start_ts, window_end_ts),
    ).fetchall()

    events = []
    for row in rows:
        event = json_loads(row["event_json"])
        if isinstance(event, dict):
            events.append(event)
        else:
            print("[!] Skipped invalid event_json row in raw_events")
    return events


def load_database_alert_history(connection: Any) -> List[Dict[str, Any]]:
    history = []
    rows = connection.execute(
        "SELECT alert_json FROM alerts ORDER BY created_at"
    ).fetchall()
    for row in rows:
        alert = json_loads(row["alert_json"])
        if isinstance(alert, dict):
            history.append(compact_alert_record(alert))
    return history


def get_event_ts(event: Dict[str, Any]) -> Optional[float]:
    """
    Returns Zeek timestamp as float.
    Most Zeek logs contain the field 'ts'.
    """

    ts = event.get("ts")
    if ts is None:
        return None

    try:
        return float(ts)
    except (TypeError, ValueError):
        return None


def format_ts(ts: Optional[float]) -> Optional[str]:
    """
    Converts a Unix timestamp into a readable UTC ISO string.
    """

    if ts is None:
        return None

    return datetime_from_ts(ts)


def datetime_from_ts(ts: float) -> str:
    # Kept as a tiny helper so the output stays readable.
    from datetime import datetime, timezone

    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


# ==========================
# TIME WINDOWING
# ==========================

def group_events_into_windows(
    events: List[Dict[str, Any]],
    window_size_seconds: int = WINDOW_SIZE_SECONDS,
    window_step_seconds: int = WINDOW_STEP_SECONDS,
) -> List[Dict[str, Any]]:
    """
    Groups events into time windows.

    Current default:
        window size = 5 minutes
        step size   = 5 minutes

    This means non-overlapping 5-minute windows.

    Later, for overlapping windows:
        window size = 5 minutes
        step size   = 1 minute
    """

    events_with_ts = []

    for event in events:
        ts = get_event_ts(event)
        if ts is None:
            continue
        events_with_ts.append((ts, event))

    if not events_with_ts:
        return []

    min_ts = min(ts for ts, _ in events_with_ts)
    max_ts = max(ts for ts, _ in events_with_ts)

    first_window_start = math.floor(min_ts / window_step_seconds) * window_step_seconds
    windows: List[Dict[str, Any]] = []

    window_start = first_window_start
    while window_start <= max_ts:
        window_end = window_start + window_size_seconds

        window_events = [
            event
            for ts, event in events_with_ts
            if window_start <= ts < window_end
        ]

        if window_events:
            windows.append({
                "window_id": f"{int(window_start)}-{int(window_end)}",
                "window_start_ts": window_start,
                "window_end_ts": window_end,
                "window_start": datetime_from_ts(window_start),
                "window_end": datetime_from_ts(window_end),
                "window_size_seconds": window_size_seconds,
                "window_step_seconds": window_step_seconds,
                "is_overlapping": window_step_seconds < window_size_seconds,
                "events": window_events,
                "event_count": len(window_events),
            })

        window_start += window_step_seconds

    return windows


# ==========================
# NODE / EDGE CREATION
# ==========================

def add_ip_node_if_missing(graph: nx.DiGraph, ip: str) -> None:
    """
    Adds an IP address as a node if it does not already exist.

    Node = device/IP address in the network graph.
    """

    if graph.has_node(ip):
        return

    graph.add_node(
        ip,

        # Basic identity
        node_type="ip",
        first_seen=None,
        last_seen=None,
        log_types=set(),

        # Connection behavior from this IP as originator/source
        total_connections=0,
        total_bytes_sent=0,
        total_bytes_received=0,

        # DNS behavior from this IP as originator/source
        dns_queries=0,
        failed_dns_queries=0,
        domains=set(),

        # HTTP behavior from this IP as originator/source
        http_requests=0,
        http_hosts=set(),
        http_methods=set(),
        user_agents=set(),

        # General behavior from this IP as originator/source
        ports=set(),
        protocols=set(),
    )


def update_seen_times(data: Dict[str, Any], ts: Optional[float]) -> None:
    if ts is None:
        return

    if data.get("first_seen") is None or ts < data["first_seen"]:
        data["first_seen"] = ts

    if data.get("last_seen") is None or ts > data["last_seen"]:
        data["last_seen"] = ts


def add_edge_if_missing(graph: nx.DiGraph, src_ip: str, dst_ip: str) -> None:
    if graph.has_edge(src_ip, dst_ip):
        return

    graph.add_edge(
        src_ip,
        dst_ip,

        # General edge behavior
        weight=0,
        first_seen=None,
        last_seen=None,
        log_types=set(),
        ports=set(),
        protocols=set(),
        services=set(),
        bytes_sent=0,
        bytes_received=0,

        # DNS behavior on this specific source -> destination edge
        dns_queries=0,
        failed_dns_queries=0,
        domains=set(),

        # HTTP behavior on this specific source -> destination edge
        http_requests=0,
        http_hosts=set(),
        http_methods=set(),
        user_agents=set(),
    )


# ==========================
# GRAPH BUILDING
# ==========================

def update_graph_with_event(graph: nx.DiGraph, event: Dict[str, Any]) -> None:
    """
    Adds one Zeek JSON event into the communication graph.
    """

    log_type = event.get("log_type")
    src_ip = event.get("id.orig_h")
    dst_ip = event.get("id.resp_h")
    ts = get_event_ts(event)

    if not src_ip or not dst_ip:
        return

    add_ip_node_if_missing(graph, src_ip)
    add_ip_node_if_missing(graph, dst_ip)
    add_edge_if_missing(graph, src_ip, dst_ip)

    src_data = graph.nodes[src_ip]
    dst_data = graph.nodes[dst_ip]
    edge_data = graph.edges[src_ip, dst_ip]

    update_seen_times(src_data, ts)
    update_seen_times(dst_data, ts)
    update_seen_times(edge_data, ts)

    if log_type:
        src_data["log_types"].add(log_type)
        dst_data["log_types"].add(log_type)
        edge_data["log_types"].add(log_type)

    # Every event between the same source and destination increases edge weight.
    edge_data["weight"] += 1

    # --------------------------
    # CONN LOG
    # --------------------------
    if log_type == "conn":
        src_data["total_connections"] += 1

        dst_port = event.get("id.resp_p")
        if dst_port is not None:
            src_data["ports"].add(dst_port)
            edge_data["ports"].add(dst_port)

        proto = event.get("proto")
        if proto:
            src_data["protocols"].add(proto)
            edge_data["protocols"].add(proto)

        service = event.get("service")
        if service:
            edge_data["services"].add(service)

        orig_bytes = event.get("orig_bytes") or 0
        resp_bytes = event.get("resp_bytes") or 0

        src_data["total_bytes_sent"] += orig_bytes
        src_data["total_bytes_received"] += resp_bytes

        edge_data["bytes_sent"] += orig_bytes
        edge_data["bytes_received"] += resp_bytes

    # --------------------------
    # DNS LOG
    # --------------------------
    elif log_type == "dns":
        src_data["dns_queries"] += 1
        edge_data["dns_queries"] += 1

        dst_port = event.get("id.resp_p")
        if dst_port is not None:
            src_data["ports"].add(dst_port)
            edge_data["ports"].add(dst_port)

        proto = event.get("proto")
        if proto:
            src_data["protocols"].add(proto)
            edge_data["protocols"].add(proto)

        query = event.get("query")
        if query:
            src_data["domains"].add(query)
            edge_data["domains"].add(query)

        rcode_name = event.get("rcode_name")
        if rcode_name and rcode_name != "NOERROR":
            src_data["failed_dns_queries"] += 1
            edge_data["failed_dns_queries"] += 1

    # --------------------------
    # HTTP LOG
    # --------------------------
    elif log_type == "http":
        src_data["http_requests"] += 1
        edge_data["http_requests"] += 1

        dst_port = event.get("id.resp_p")
        if dst_port is not None:
            src_data["ports"].add(dst_port)
            edge_data["ports"].add(dst_port)

        proto = event.get("proto")
        if proto:
            src_data["protocols"].add(proto)
            edge_data["protocols"].add(proto)

        host = event.get("host")
        if host:
            src_data["http_hosts"].add(host)
            edge_data["http_hosts"].add(host)

        method = event.get("method")
        if method:
            src_data["http_methods"].add(method)
            edge_data["http_methods"].add(method)

        user_agent = event.get("user_agent")
        if user_agent:
            src_data["user_agents"].add(user_agent)
            edge_data["user_agents"].add(user_agent)


def build_communication_graph(events: List[Dict[str, Any]]) -> nx.DiGraph:
    """
    Builds a directed NetworkX communication graph from Zeek JSON events.

    Directed graph means:
        source IP ---> destination IP

    Nodes = IP addresses
    Edges = communication relationships between IP addresses
    """

    graph = nx.DiGraph()

    for event in events:
        update_graph_with_event(graph, event)

    return graph


# ==========================
# JSON SAFE CONVERSION
# ==========================

def make_json_safe(value: Any) -> Any:
    """
    Converts Python objects that JSON cannot understand into JSON-safe objects.
    """

    if isinstance(value, set):
        return sorted(list(value))

    if isinstance(value, dict):
        return {key: make_json_safe(val) for key, val in value.items()}

    if isinstance(value, list):
        return [make_json_safe(item) for item in value]

    return value


# ==========================
# EDGE SUMMARIES
# ==========================

def edge_summary(graph: nx.DiGraph, source: str, target: str) -> Dict[str, Any]:
    data = graph.edges[source, target]

    return make_json_safe({
        "source": source,
        "target": target,
        "weight": data.get("weight", 0),
        "first_seen": format_ts(data.get("first_seen")),
        "last_seen": format_ts(data.get("last_seen")),
        "log_types": data.get("log_types", set()),
        "ports": data.get("ports", set()),
        "protocols": data.get("protocols", set()),
        "services": data.get("services", set()),
        "bytes_sent": data.get("bytes_sent", 0),
        "bytes_received": data.get("bytes_received", 0),
        "dns_queries": data.get("dns_queries", 0),
        "failed_dns_queries": data.get("failed_dns_queries", 0),
        "domains": data.get("domains", set()),
        "http_requests": data.get("http_requests", 0),
        "http_hosts": data.get("http_hosts", set()),
        "http_methods": data.get("http_methods", set()),
        "user_agents": data.get("user_agents", set()),
    })


def top_edges_for_node(
    graph: nx.DiGraph,
    node: str,
    direction: str,
    limit: int = TOP_EDGE_LIMIT,
) -> List[Dict[str, Any]]:
    """
    Returns the strongest edges related to this node.
    direction can be 'outgoing' or 'incoming'.
    """

    edges = []

    if direction == "outgoing":
        for target in graph.successors(node):
            edges.append(edge_summary(graph, node, target))
    elif direction == "incoming":
        for source in graph.predecessors(node):
            edges.append(edge_summary(graph, source, node))

    edges.sort(key=lambda item: item.get("weight", 0), reverse=True)
    return edges[:limit]


# ==========================
# THRESHOLD / ALERT LOGIC
# ==========================

def add_trigger_if_threshold_crossed(
    triggers: List[Dict[str, Any]],
    trigger_id: str,
    category: str,
    description: str,
    observed_value: Any,
    threshold_value: Any,
    priority_points: int,
    evidence: Optional[Dict[str, Any]] = None,
) -> int:
    """
    Adds a trigger if a threshold is crossed.

    Returns the priority points added.
    """

    if observed_value <= threshold_value:
        return 0

    triggers.append({
        "id": trigger_id,
        "category": category,
        "description": description,
        "observed_value": observed_value,
        "threshold_value": threshold_value,
        "priority_points": priority_points,
        "evidence": evidence or {},
    })

    return priority_points


def add_failed_dns_trigger(
    triggers: List[Dict[str, Any]],
    trigger_id: str,
    category: str,
    description: str,
    dns_queries: int,
    failed_dns_queries: int,
    count_threshold: int,
    priority_points: int,
    evidence: Optional[Dict[str, Any]] = None,
) -> int:
    """
    Failed-DNS trigger based on failure RATE, not raw count.

    Needs all three conditions:
      1. enough queries for a rate to mean anything
      2. more failures than the count threshold
      3. a failure rate above FAILED_DNS_RATIO

    Normal hosts fail a third of their lookups without anything being wrong.
    DGA beaconing and DNS tunnelling fail most of theirs.
    """

    if dns_queries < FAILED_DNS_MIN_QUERIES:
        return 0

    if failed_dns_queries <= count_threshold:
        return 0

    ratio = failed_dns_queries / dns_queries

    if ratio <= FAILED_DNS_RATIO:
        return 0

    evidence = dict(evidence or {})
    evidence.update({
        "dns_queries": dns_queries,
        "failed_dns_queries": failed_dns_queries,
        "failure_ratio": round(ratio, 3),
        "ratio_threshold": FAILED_DNS_RATIO,
    })

    triggers.append({
        "id": trigger_id,
        "category": category,
        "description": f"{description} ({failed_dns_queries}/{dns_queries} = {round(ratio * 100)}% failed)",
        "observed_value": failed_dns_queries,
        "threshold_value": count_threshold,
        "priority_points": priority_points,
        "evidence": evidence,
    })

    return priority_points


def check_edge_thresholds(
    graph: nx.DiGraph,
    node: str,
    direction: str,
) -> List[Dict[str, Any]]:
    """
    Checks each specific edge connected to the node.

    This fixes the weakness of only looking at weighted_out_degree as one total number.
    Now we can know if the traffic went to one IP or many IPs.
    """

    suspicious_edges = []

    if direction == "outgoing":
        edge_pairs = [(node, target) for target in graph.successors(node)]
    else:
        edge_pairs = [(source, node) for source in graph.predecessors(node)]

    for source, target in edge_pairs:
        data = graph.edges[source, target]
        edge_triggers: List[Dict[str, Any]] = []
        edge_priority = 0

        # A host talking DNS to the internal resolver is the single largest
        # source of false positives in this detector. Volume rules are skipped
        # for that edge; the DNS content rules below still apply to it.
        is_resolver_edge = is_local_dns_edge(target, data)

        if not is_resolver_edge:
            edge_priority += add_trigger_if_threshold_crossed(
                edge_triggers,
                trigger_id=f"{direction}_edge.high_weight",
                category="edge_volume",
                description=f"High number of events on edge {source} -> {target}",
                observed_value=data.get("weight", 0),
                threshold_value=THRESHOLDS["edge_weight"],
                priority_points=PRIORITY_POINTS["edge"],
            )

        edge_priority += add_trigger_if_threshold_crossed(
            edge_triggers,
            trigger_id=f"{direction}_edge.large_bytes_sent",
            category="edge_data_volume",
            description=f"Large bytes sent on edge {source} -> {target}",
            observed_value=data.get("bytes_sent", 0),
            threshold_value=THRESHOLDS["edge_bytes_sent"],
            priority_points=PRIORITY_POINTS["data_volume"],
        )

        edge_priority += add_trigger_if_threshold_crossed(
            edge_triggers,
            trigger_id=f"{direction}_edge.large_bytes_received",
            category="edge_data_volume",
            description=f"Large bytes received on edge {source} -> {target}",
            observed_value=data.get("bytes_received", 0),
            threshold_value=THRESHOLDS["edge_bytes_received"],
            priority_points=PRIORITY_POINTS["data_volume"],
        )

        edge_priority += add_trigger_if_threshold_crossed(
            edge_triggers,
            trigger_id=f"{direction}_edge.many_ports",
            category="edge_ports",
            description=f"Many destination ports used on edge {source} -> {target}",
            observed_value=len(data.get("ports", set())),
            threshold_value=THRESHOLDS["edge_unique_ports"],
            priority_points=PRIORITY_POINTS["ports_protocols"],
            evidence={"ports": make_json_safe(data.get("ports", set()))},
        )

        # DNS-specific per-edge checks.
        # Raw query volume to the internal resolver is expected, so it is only
        # checked on edges that are not the resolver.
        if not is_resolver_edge:
            edge_priority += add_trigger_if_threshold_crossed(
                edge_triggers,
                trigger_id=f"{direction}_edge.high_dns_queries",
                category="edge_dns",
                description=f"High DNS activity on edge {source} -> {target}",
                observed_value=data.get("dns_queries", 0),
                threshold_value=THRESHOLDS["edge_dns_queries"],
                priority_points=PRIORITY_POINTS["dns"],
            )

        edge_priority += add_trigger_if_threshold_crossed(
            edge_triggers,
            trigger_id=f"{direction}_edge.many_domains",
            category="edge_dns",
            description=f"Many unique DNS domains on edge {source} -> {target}",
            observed_value=len(data.get("domains", set())),
            threshold_value=THRESHOLDS["edge_unique_domains"],
            priority_points=PRIORITY_POINTS["dns"],
            evidence={"domains": make_json_safe(data.get("domains", set()))},
        )

        edge_priority += add_failed_dns_trigger(
            edge_triggers,
            trigger_id=f"{direction}_edge.failed_dns_queries",
            category="edge_dns",
            description=f"High DNS failure rate on edge {source} -> {target}",
            dns_queries=data.get("dns_queries", 0),
            failed_dns_queries=data.get("failed_dns_queries", 0),
            count_threshold=THRESHOLDS["edge_failed_dns_queries"],
            priority_points=PRIORITY_POINTS["dns"],
        )

        # HTTP-specific per-edge checks.
        edge_priority += add_trigger_if_threshold_crossed(
            edge_triggers,
            trigger_id=f"{direction}_edge.high_http_requests",
            category="edge_http",
            description=f"High HTTP activity on edge {source} -> {target}",
            observed_value=data.get("http_requests", 0),
            threshold_value=THRESHOLDS["edge_http_requests"],
            priority_points=PRIORITY_POINTS["http"],
        )

        edge_priority += add_trigger_if_threshold_crossed(
            edge_triggers,
            trigger_id=f"{direction}_edge.many_http_hosts",
            category="edge_http",
            description=f"Many HTTP hosts on edge {source} -> {target}",
            observed_value=len(data.get("http_hosts", set())),
            threshold_value=THRESHOLDS["edge_unique_http_hosts"],
            priority_points=PRIORITY_POINTS["http"],
            evidence={"http_hosts": make_json_safe(data.get("http_hosts", set()))},
        )

        edge_priority += add_trigger_if_threshold_crossed(
            edge_triggers,
            trigger_id=f"{direction}_edge.many_user_agents",
            category="edge_http",
            description=f"Many HTTP user agents on edge {source} -> {target}",
            observed_value=len(data.get("user_agents", set())),
            threshold_value=THRESHOLDS["edge_unique_user_agents"],
            priority_points=PRIORITY_POINTS["http"],
            evidence={"user_agents": make_json_safe(data.get("user_agents", set()))},
        )

        if edge_triggers:
            summary = edge_summary(graph, source, target)
            summary["direction_relative_to_node"] = direction
            summary["is_local_dns_edge"] = is_resolver_edge
            summary["edge_priority_score"] = edge_priority
            summary["edge_triggers"] = edge_triggers
            suspicious_edges.append(summary)

    suspicious_edges.sort(key=lambda item: item.get("edge_priority_score", 0), reverse=True)
    return suspicious_edges


def analyze_node_in_window(
    graph: nx.DiGraph,
    node: str,
    window_info: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Checks one node inside one time window.

    Important:
    - A node alerts when its crossed thresholds reach MIN_PRIORITY_SCORE_TO_ALERT.
    - priority_score is only for ordering alerts.
    - There is no severity rating here. The later analysis stage decides that.
    """

    node_data = graph.nodes[node]

    out_degree = graph.out_degree(node)
    in_degree = graph.in_degree(node)
    weighted_out_degree = graph.out_degree(node, weight="weight")
    weighted_in_degree = graph.in_degree(node, weight="weight")

    total_connections = node_data["total_connections"]
    total_bytes_sent = node_data["total_bytes_sent"]
    total_bytes_received = node_data["total_bytes_received"]

    dns_queries = node_data["dns_queries"]
    failed_dns_queries = node_data["failed_dns_queries"]
    unique_domains = len(node_data["domains"])

    http_requests = node_data["http_requests"]
    unique_http_hosts = len(node_data["http_hosts"])
    unique_user_agents = len(node_data["user_agents"])

    unique_ports = len(node_data["ports"])
    protocols_count = len(node_data["protocols"])

    triggers: List[Dict[str, Any]] = []
    priority_score = 0

    # --------------------------
    # WHOLE-NODE GRAPH RULES
    # --------------------------
    priority_score += add_trigger_if_threshold_crossed(
        triggers,
        "node.high_out_degree",
        "graph",
        f"Node contacted many unique destination IPs: {out_degree}",
        out_degree,
        THRESHOLDS["out_degree"],
        PRIORITY_POINTS["graph"],
    )

    priority_score += add_trigger_if_threshold_crossed(
        triggers,
        "node.high_weighted_out_degree",
        "graph",
        f"Node has high total outgoing event volume: {weighted_out_degree}",
        weighted_out_degree,
        THRESHOLDS["weighted_out_degree"],
        PRIORITY_POINTS["weak"],
    )

    # Gateways, resolvers and proxies are supposed to receive traffic from
    # everyone. Alerting on that means alerting on them forever.
    node_is_infrastructure = is_infrastructure_node(node)

    if not node_is_infrastructure:
        priority_score += add_trigger_if_threshold_crossed(
            triggers,
            "node.high_in_degree",
            "graph",
            f"Node was contacted by many unique source IPs: {in_degree}",
            in_degree,
            THRESHOLDS["in_degree"],
            PRIORITY_POINTS["graph"],
        )

        priority_score += add_trigger_if_threshold_crossed(
            triggers,
            "node.high_weighted_in_degree",
            "graph",
            f"Node has high total incoming event volume: {weighted_in_degree}",
            weighted_in_degree,
            THRESHOLDS["weighted_in_degree"],
            PRIORITY_POINTS["weak"],
        )

    # --------------------------
    # WHOLE-NODE PORT / PROTOCOL RULES
    # --------------------------
    priority_score += add_trigger_if_threshold_crossed(
        triggers,
        "node.many_ports",
        "ports_protocols",
        f"Node used many destination ports: {unique_ports}",
        unique_ports,
        THRESHOLDS["unique_ports"],
        PRIORITY_POINTS["ports_protocols"],
        evidence={"ports": make_json_safe(node_data["ports"])},
    )

    priority_score += add_trigger_if_threshold_crossed(
        triggers,
        "node.many_protocols",
        "ports_protocols",
        f"Node used many protocols: {protocols_count}",
        protocols_count,
        THRESHOLDS["protocols_count"],
        PRIORITY_POINTS["weak"],
        evidence={"protocols": make_json_safe(node_data["protocols"])},
    )

    # --------------------------
    # WHOLE-NODE DNS RULES
    # --------------------------
    priority_score += add_trigger_if_threshold_crossed(
        triggers,
        "node.high_dns_queries",
        "dns",
        f"Node made many DNS queries: {dns_queries}",
        dns_queries,
        THRESHOLDS["dns_queries"],
        PRIORITY_POINTS["dns"],
    )

    priority_score += add_trigger_if_threshold_crossed(
        triggers,
        "node.many_unique_domains",
        "dns",
        f"Node queried many unique domains: {unique_domains}",
        unique_domains,
        THRESHOLDS["unique_domains"],
        PRIORITY_POINTS["dns"],
        evidence={"domains": make_json_safe(node_data["domains"])},
    )

    priority_score += add_failed_dns_trigger(
        triggers,
        "node.failed_dns_queries",
        "dns",
        "Node has a high DNS failure rate",
        dns_queries=dns_queries,
        failed_dns_queries=failed_dns_queries,
        count_threshold=THRESHOLDS["failed_dns_queries"],
        priority_points=PRIORITY_POINTS["dns"],
    )

    # --------------------------
    # WHOLE-NODE HTTP RULES
    # --------------------------
    priority_score += add_trigger_if_threshold_crossed(
        triggers,
        "node.high_http_requests",
        "http",
        f"Node made many HTTP requests: {http_requests}",
        http_requests,
        THRESHOLDS["http_requests"],
        PRIORITY_POINTS["http"],
    )

    priority_score += add_trigger_if_threshold_crossed(
        triggers,
        "node.many_http_hosts",
        "http",
        f"Node contacted many HTTP hosts: {unique_http_hosts}",
        unique_http_hosts,
        THRESHOLDS["unique_http_hosts"],
        PRIORITY_POINTS["http"],
        evidence={"http_hosts": make_json_safe(node_data["http_hosts"])},
    )

    priority_score += add_trigger_if_threshold_crossed(
        triggers,
        "node.many_user_agents",
        "http",
        f"Node used many different HTTP user agents: {unique_user_agents}",
        unique_user_agents,
        THRESHOLDS["unique_user_agents"],
        PRIORITY_POINTS["http"],
        evidence={"user_agents": make_json_safe(node_data["user_agents"])},
    )

    # --------------------------
    # WHOLE-NODE DATA VOLUME RULES
    # --------------------------
    priority_score += add_trigger_if_threshold_crossed(
        triggers,
        "node.large_bytes_sent",
        "data_volume",
        f"Node sent a large amount of data: {total_bytes_sent} bytes",
        total_bytes_sent,
        THRESHOLDS["total_bytes_sent"],
        PRIORITY_POINTS["data_volume"],
    )

    priority_score += add_trigger_if_threshold_crossed(
        triggers,
        "node.large_bytes_received",
        "data_volume",
        f"Node received a large amount of data: {total_bytes_received} bytes",
        total_bytes_received,
        THRESHOLDS["total_bytes_received"],
        PRIORITY_POINTS["data_volume"],
    )

    # --------------------------
    # PER-EDGE RULES
    # --------------------------
    suspicious_outgoing_edges = check_edge_thresholds(graph, node, "outgoing")

    # Every suspicious edge would otherwise raise two alerts: one on the source
    # node and a mirror image on the destination. For infrastructure the mirror
    # adds nothing, the interesting party is always the host on the other end.
    if node_is_infrastructure:
        suspicious_incoming_edges: List[Dict[str, Any]] = []
    else:
        suspicious_incoming_edges = check_edge_thresholds(graph, node, "incoming")

    for edge in suspicious_outgoing_edges + suspicious_incoming_edges:
        for edge_trigger in edge["edge_triggers"]:
            triggers.append({
                **edge_trigger,
                "edge": {
                    "source": edge["source"],
                    "target": edge["target"],
                    "direction_relative_to_node": edge["direction_relative_to_node"],
                }
            })
            priority_score += edge_trigger.get("priority_points", 0)

    is_alert = bool(triggers) and priority_score >= MIN_PRIORITY_SCORE_TO_ALERT

    alert_id = f"alert:{window_info['window_id']}:{node}"

    return make_json_safe({
        "alert_id": alert_id,
        "detector_type": "networkx_graph_detector_v2_windowed_edge_aware",
        "is_alert": is_alert,
        "priority_score": priority_score,
        "min_priority_score_to_alert": MIN_PRIORITY_SCORE_TO_ALERT,
        "is_infrastructure_node": node_is_infrastructure,
        "decision_logic": (
            "A node is alerted when its crossed thresholds add up to at least "
            "min_priority_score_to_alert inside the window. The score is for "
            "priority ordering only, not severity. Severity is decided by the "
            "later analysis stage."
        ),

        "window": {
            "window_id": window_info["window_id"],
            "window_start_ts": window_info["window_start_ts"],
            "window_end_ts": window_info["window_end_ts"],
            "window_start": window_info["window_start"],
            "window_end": window_info["window_end"],
            "window_size_seconds": window_info["window_size_seconds"],
            "window_step_seconds": window_info["window_step_seconds"],
            "is_overlapping": window_info["is_overlapping"],
            "event_count_in_window": window_info["event_count"],
        },

        "node": node,
        "node_first_seen": format_ts(node_data.get("first_seen")),
        "node_last_seen": format_ts(node_data.get("last_seen")),

        "triggers": triggers,

        "graph_metrics": {
            "out_degree": out_degree,
            "in_degree": in_degree,
            "weighted_out_degree": weighted_out_degree,
            "weighted_in_degree": weighted_in_degree,
        },

        "behavior_features": {
            "total_connections": total_connections,
            "unique_destination_ips": out_degree,
            "unique_source_ips": in_degree,
            "unique_ports": unique_ports,
            "protocols_count": protocols_count,
            "dns_queries": dns_queries,
            "unique_domains": unique_domains,
            "failed_dns_queries": failed_dns_queries,
            "http_requests": http_requests,
            "unique_http_hosts": unique_http_hosts,
            "unique_user_agents": unique_user_agents,
            "total_bytes_sent": total_bytes_sent,
            "total_bytes_received": total_bytes_received,
        },

        "node_context": {
            "ports": node_data["ports"],
            "protocols": node_data["protocols"],
            "domains": node_data["domains"],
            "http_hosts": node_data["http_hosts"],
            "http_methods": node_data["http_methods"],
            "user_agents": node_data["user_agents"],
            "log_types": node_data["log_types"],
        },

        "neighbors": {
            "outgoing_destinations": list(graph.successors(node)),
            "incoming_sources": list(graph.predecessors(node)),
        },

        "edge_context": {
            "top_outgoing_edges": top_edges_for_node(graph, node, "outgoing"),
            "top_incoming_edges": top_edges_for_node(graph, node, "incoming"),
            "suspicious_outgoing_edges": suspicious_outgoing_edges,
            "suspicious_incoming_edges": suspicious_incoming_edges,
        },
    })


# ==========================
# ALERT HISTORY
# ==========================

def load_alert_history() -> List[Dict[str, Any]]:
    """
    Loads previously saved compact alerts.

    Used for two things: repeat suppression inside this script, and as 24-hour
    context for whatever consumes the alerts afterwards.
    """

    if not ALERT_HISTORY_FILE.exists():
        return []

    history = []

    with ALERT_HISTORY_FILE.open("r", encoding="utf-8", errors="replace") as file:
        for line in file:
            line = line.strip()
            if not line:
                continue
            try:
                history.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    return history


def filter_recent_history(
    history: List[Dict[str, Any]],
    reference_ts: float,
    hours: int = ALERT_HISTORY_HOURS,
    exclude_alert_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Keeps only alerts from the last N hours compared to the current alert window.
    """

    cutoff = reference_ts - (hours * 3600)
    recent = []

    for alert in history:
        if exclude_alert_id and alert.get("alert_id") == exclude_alert_id:
            continue

        alert_ts = alert.get("window_end_ts")
        if alert_ts is None:
            continue

        if cutoff <= float(alert_ts) <= reference_ts:
            recent.append(alert)

    recent.sort(key=lambda item: item.get("window_end_ts", 0))
    return recent


def compact_alert_record(alert: Dict[str, Any]) -> Dict[str, Any]:
    """
    Stores a compact version of an alert in alert_history.jsonl.
    Only the fields needed for correlation and repeat suppression.
    """

    outgoing_edges = alert.get("edge_context", {}).get("suspicious_outgoing_edges", [])
    incoming_edges = alert.get("edge_context", {}).get("suspicious_incoming_edges", [])

    return {
        "alert_id": alert["alert_id"],
        "detector_type": alert["detector_type"],
        "node": alert["node"],
        "window_id": alert["window"]["window_id"],
        "window_start_ts": alert["window"]["window_start_ts"],
        "window_end_ts": alert["window"]["window_end_ts"],
        "window_start": alert["window"]["window_start"],
        "window_end": alert["window"]["window_end"],
        "priority_score": alert["priority_score"],
        "trigger_ids": [trigger["id"] for trigger in alert.get("triggers", [])],
        "trigger_categories": sorted(list({trigger["category"] for trigger in alert.get("triggers", [])})),
        "graph_metrics": alert.get("graph_metrics", {}),
        "behavior_features": alert.get("behavior_features", {}),
        "suspicious_edge_count": len(outgoing_edges) + len(incoming_edges),
        "suspicious_outgoing_edges": [
            {
                "source": edge["source"],
                "target": edge["target"],
                "weight": edge["weight"],
                "ports": edge.get("ports", []),
                "protocols": edge.get("protocols", []),
                "trigger_ids": [trigger["id"] for trigger in edge.get("edge_triggers", [])],
            }
            for edge in outgoing_edges[:5]
        ],
        "suspicious_incoming_edges": [
            {
                "source": edge["source"],
                "target": edge["target"],
                "weight": edge["weight"],
                "ports": edge.get("ports", []),
                "protocols": edge.get("protocols", []),
                "trigger_ids": [trigger["id"] for trigger in edge.get("edge_triggers", [])],
            }
            for edge in incoming_edges[:5]
        ],
    }


def save_alert_history(
    prior_history: List[Dict[str, Any]],
    new_records: List[Dict[str, Any]],
    reference_ts: Optional[float] = None,
) -> None:
    """
    Appends alerts produced by this incremental run without rewriting history.

    The existing parameters are retained so the detector's call site and alert
    construction behavior stay unchanged.
    """

    if not new_records:
        return

    ALERT_HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)

    with ALERT_HISTORY_FILE.open("a", encoding="utf-8") as file:
        for record in new_records:
            file.write(json.dumps(record, ensure_ascii=False) + "\n")


# ==========================
# GRAPH JSON / VISUALIZATION
# ==========================

def graph_to_json_safe(graph: nx.DiGraph) -> Dict[str, Any]:
    nodes = []

    for node, data in graph.nodes(data=True):
        safe_data = make_json_safe(data)
        safe_data["first_seen"] = format_ts(data.get("first_seen"))
        safe_data["last_seen"] = format_ts(data.get("last_seen"))
        nodes.append({
            "id": node,
            "attributes": safe_data,
        })

    edges = []

    for source, target, data in graph.edges(data=True):
        safe_data = make_json_safe(data)
        safe_data["first_seen"] = format_ts(data.get("first_seen"))
        safe_data["last_seen"] = format_ts(data.get("last_seen"))
        edges.append({
            "source": source,
            "target": target,
            "attributes": safe_data,
        })

    return {
        "nodes": nodes,
        "edges": edges,
    }


def visualize_graph(graph: nx.DiGraph) -> None:
    """
    Creates a PNG image of the NetworkX graph.

    Nodes = IP addresses
    Arrows = network communication
    Bigger node = talks to more destinations
    Thicker edge = more communication between two IPs
    """

    if graph.number_of_nodes() == 0:
        print("[!] Graph is empty. No visualization created.")
        return

    plt.figure(figsize=(14, 10))
    position = nx.spring_layout(graph, seed=42, k=0.8)

    node_sizes = []
    for node in graph.nodes():
        out_degree = graph.out_degree(node)
        size = 800 + (out_degree * 300)
        node_sizes.append(size)

    edge_widths = []
    for source, target in graph.edges():
        weight = graph.edges[source, target].get("weight", 1)
        width = 1 + min(weight, 10) * 0.3
        edge_widths.append(width)

    nx.draw_networkx_nodes(
        graph,
        position,
        node_size=node_sizes,
        alpha=0.85,
    )

    nx.draw_networkx_edges(
        graph,
        position,
        arrows=True,
        arrowstyle="->",
        arrowsize=15,
        width=edge_widths,
        alpha=0.6,
    )

    nx.draw_networkx_labels(
        graph,
        position,
        font_size=8,
    )

    plt.title("Network Communication Graph - Zeek Logs")
    plt.axis("off")
    plt.tight_layout()
    plt.savefig(GRAPH_IMAGE_FILE, dpi=300)
    plt.close()

    print(f"[+] Graph visualization saved to: {GRAPH_IMAGE_FILE}")


# ==========================
# REPEAT SUPPRESSION
# ==========================

def trigger_signature(node: str, trigger_ids: List[str], edge_targets: List[str]) -> str:
    """
    Identifies 'the same finding again'.

    Same node + same set of trigger ids + same set of involved edges = a repeat
    of behavior that was already reported, not a new discovery.
    """

    triggers_part = ",".join(sorted(set(trigger_ids)))
    edges_part = ",".join(sorted(set(edge_targets)))
    return f"{node}|{triggers_part}|{edges_part}"


def signature_from_alert(alert: Dict[str, Any]) -> str:
    edge_context = alert.get("edge_context", {})
    edges = edge_context.get("suspicious_outgoing_edges", []) + edge_context.get("suspicious_incoming_edges", [])
    edge_targets = [f"{edge['source']}->{edge['target']}" for edge in edges]
    trigger_ids = [trigger["id"] for trigger in alert.get("triggers", [])]

    return trigger_signature(alert["node"], trigger_ids, edge_targets)


def signature_from_history_record(record: Dict[str, Any]) -> str:
    edges = record.get("suspicious_outgoing_edges", []) + record.get("suspicious_incoming_edges", [])
    edge_targets = [f"{edge['source']}->{edge['target']}" for edge in edges]

    return trigger_signature(record["node"], record.get("trigger_ids", []), edge_targets)


def build_suppression_state(history: List[Dict[str, Any]]) -> Dict[str, float]:
    """
    Last time each signature was actually emitted, seeded from alert history so
    suppression survives across detector runs.
    """

    last_seen: Dict[str, float] = {}

    for record in history:
        ts = record.get("window_end_ts")
        if ts is None:
            continue

        signature = signature_from_history_record(record)
        last_seen[signature] = max(float(ts), last_seen.get(signature, 0.0))

    return last_seen


# ==========================
# SAVE RESULTS
# ==========================

def save_results(
    findings: List[Dict[str, Any]],
    window_summaries: List[Dict[str, Any]],
    aggregate_graph: nx.DiGraph,
    suppressed_count: int = 0,
    latest_safe_event_ts: Optional[float] = None,
) -> None:
    """
    Saves:
    1. detector run summary
    2. window summaries
    3. the alerts themselves

    Nothing here talks to a model. A separate management script reads this file
    and alert_history.jsonl and decides what to send where.
    """

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_FILE.open("a", encoding="utf-8") as output:
        output.write(json.dumps({
            "type": "detector_run_summary",
            "detector": "networkx_graph_detector_v2_windowed_edge_aware",
            "input_source": "sqlite:raw_events",
            "output_file": str(OUTPUT_FILE),
            "alert_history_file": str(ALERT_HISTORY_FILE),
            "window_size_seconds": WINDOW_SIZE_SECONDS,
            "window_step_seconds": WINDOW_STEP_SECONDS,
            "is_overlapping": WINDOW_STEP_SECONDS < WINDOW_SIZE_SECONDS,
            "total_windows": len(window_summaries),
            "total_alerts": len(findings),
            "suppressed_repeat_alerts": suppressed_count,
            "latest_safe_event_ts": latest_safe_event_ts,
            "noise_control": {
                "min_priority_score_to_alert": MIN_PRIORITY_SCORE_TO_ALERT,
                "suppress_repeat_seconds": SUPPRESS_REPEAT_SECONDS,
                "window_scale_applied_to_thresholds": WINDOW_SCALE,
            },
            "thresholds_used": THRESHOLDS,
            "aggregate_graph": {
                "total_nodes": aggregate_graph.number_of_nodes(),
                "total_edges": aggregate_graph.number_of_edges(),
            },
        }, ensure_ascii=False) + "\n")

        for summary in window_summaries:
            output.write(json.dumps({
                "type": "window_summary",
                **summary,
            }, ensure_ascii=False) + "\n")

        for finding in findings:
            output.write(json.dumps({
                "type": "alert",
                **finding,
            }, ensure_ascii=False) + "\n")


# ==========================
# MAIN
# ==========================

def main() -> None:
    print("[+] Starting NetworkX graph detector v2")
    print("[+] Reading events from SQLite raw_events")
    print(f"[+] Writing findings to: {OUTPUT_FILE}")
    print(f"[+] Alert history file: {ALERT_HISTORY_FILE}")
    print(f"[+] Window size: {WINDOW_SIZE_SECONDS} seconds")
    print(f"[+] Window step: {WINDOW_STEP_SECONDS} seconds")
    print(f"[+] Overlapping windows: {WINDOW_STEP_SECONDS < WINDOW_SIZE_SECONDS}")
    print(f"[+] Min priority score to alert: {MIN_PRIORITY_SCORE_TO_ALERT}")
    print(f"[+] Repeat suppression window: {SUPPRESS_REPEAT_SECONDS} seconds")
    print()

    init_db()
    connection = connect_db()
    latest_safe_event_ts = get_latest_safe_event_ts(connection)
    candidate_windows = find_unfinalized_windows(connection)

    if not candidate_windows:
        print("[+] No new database events to process.")
        save_results([], [], nx.DiGraph(), latest_safe_event_ts=latest_safe_event_ts)
        connection.close()
        return

    safe_windows = [
        window for window in candidate_windows
        if latest_safe_event_ts is not None
        and window["window_end_ts"] <= latest_safe_event_ts
    ]
    if not safe_windows:
        print("[+] No safe unfinalized windows ready to process.")
        save_results([], [], nx.DiGraph(), latest_safe_event_ts=latest_safe_event_ts)
        connection.close()
        return

    print(f"[+] Latest safe event timestamp: {latest_safe_event_ts}")
    print(f"[+] Processing {len(safe_windows)} safe unfinalized windows")

    existing_history = load_database_alert_history(connection)
    new_history_records: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    window_summaries: List[Dict[str, Any]] = []
    processed_events: List[Dict[str, Any]] = []

    # Repeat suppression state is seeded from SQLite alerts.
    last_emitted = build_suppression_state(existing_history)
    repeat_counts: Dict[str, int] = {}
    suppressed_count = 0

    for candidate in safe_windows:
        window_events = load_database_window_events(
            connection,
            candidate["window_start_ts"],
            candidate["window_end_ts"],
        )
        window_info = {
            **candidate,
            "window_start": datetime_from_ts(candidate["window_start_ts"]),
            "window_end": datetime_from_ts(candidate["window_end_ts"]),
            "window_size_seconds": WINDOW_SIZE_SECONDS,
            "window_step_seconds": WINDOW_STEP_SECONDS,
            "is_overlapping": False,
            "events": window_events,
            "event_count": len(window_events),
        }
        processed_events.extend(window_events)
        graph = build_communication_graph(window_info["events"])

        candidate_alerts: List[Dict[str, Any]] = []
        window_suppressed_count = 0

        for node in graph.nodes():
            alert = analyze_node_in_window(graph, node, window_info)

            if not alert["is_alert"]:
                continue

            # Same node, same triggers, same edges as something already
            # reported recently -> count it, do not report it again.
            signature = signature_from_alert(alert)
            window_end_ts = alert["window"]["window_end_ts"]
            previous_ts = last_emitted.get(signature)

            if (
                SUPPRESS_REPEAT_SECONDS > 0
                and previous_ts is not None
                and 0 <= window_end_ts - previous_ts < SUPPRESS_REPEAT_SECONDS
            ):
                repeat_counts[signature] = repeat_counts.get(signature, 0) + 1
                suppressed_count += 1
                window_suppressed_count += 1
                continue

            alert["repeat_signature"] = signature
            alert["suppressed_repeats_since_last_alert"] = repeat_counts.pop(signature, 0)
            alert["previously_alerted_at"] = format_ts(previous_ts)

            last_emitted[signature] = window_end_ts

            candidate_alerts.append(alert)

        window_summary = {
            "window_id": window_info["window_id"],
            "window_start_ts": window_info["window_start_ts"],
            "window_end_ts": window_info["window_end_ts"],
            "window_start": window_info["window_start"],
            "window_end": window_info["window_end"],
            "event_count": window_info["event_count"],
            "total_nodes": graph.number_of_nodes(),
            "total_edges": graph.number_of_edges(),
            "alert_count": 0,
            "suppressed_repeat_count": window_suppressed_count,
        }

        inserted_alerts: List[Dict[str, Any]] = []
        with connection:
            for alert in candidate_alerts:
                cursor = connection.execute(
                    """
                    INSERT OR IGNORE INTO alerts (
                        alert_id, window_id, node, priority_score,
                        is_suppressed_repeat, alert_json, created_at
                    ) VALUES (?, ?, ?, ?, 0, ?, ?)
                    """,
                    (
                        alert["alert_id"],
                        window_info["window_id"],
                        alert["node"],
                        alert["priority_score"],
                        json_dumps(alert),
                        utc_now_iso(),
                    ),
                )
                if cursor.rowcount == 1:
                    inserted_alerts.append(alert)
                else:
                    suppressed_count += 1
                    window_suppressed_count += 1

            window_summary["alert_count"] = len(inserted_alerts)
            window_summary["suppressed_repeat_count"] = window_suppressed_count
            connection.execute(
                """
                INSERT INTO detector_windows (
                    window_id, window_start_ts, window_end_ts, status,
                    finalized_at, event_count, alert_count,
                    suppressed_repeat_count, summary_json
                ) VALUES (?, ?, ?, 'finalized', ?, ?, ?, ?, ?)
                ON CONFLICT(window_id) DO UPDATE SET
                    status = 'finalized',
                    finalized_at = excluded.finalized_at,
                    event_count = excluded.event_count,
                    alert_count = excluded.alert_count,
                    suppressed_repeat_count = excluded.suppressed_repeat_count,
                    summary_json = excluded.summary_json
                WHERE detector_windows.status != 'finalized'
                """,
                (
                    window_info["window_id"],
                    window_info["window_start_ts"],
                    window_info["window_end_ts"],
                    utc_now_iso(),
                    window_info["event_count"],
                    len(inserted_alerts),
                    window_suppressed_count,
                    json_dumps(window_summary),
                ),
            )

        findings.extend(inserted_alerts)
        new_history_records.extend(compact_alert_record(alert) for alert in inserted_alerts)
        window_summaries.append(window_summary)

        for alert in inserted_alerts:
            print("=" * 60)
            print(f"Alert: {alert['alert_id']}")
            print(f"Node: {alert['node']}")
            print(f"Window: {alert['window']['window_start']} -> {alert['window']['window_end']}")
            print(f"Priority score: {alert['priority_score']}")
            if alert["suppressed_repeats_since_last_alert"]:
                print(f"Repeats folded in: {alert['suppressed_repeats_since_last_alert']}")
            print("Triggers:")
            for trigger in alert["triggers"]:
                print(f" - {trigger['id']}: {trigger['description']}")

    aggregate_graph = build_communication_graph(processed_events)
    visualize_graph(aggregate_graph)

    save_alert_history(existing_history, new_history_records)
    save_results(
        findings,
        window_summaries,
        aggregate_graph,
        suppressed_count,
        latest_safe_event_ts,
    )
    connection.close()

    print()
    print("[+] Detection finished")
    print(f"[+] Alerts: {len(findings)}")
    print(f"[+] Suppressed repeats: {suppressed_count}")
    print(f"[+] Results saved to: {OUTPUT_FILE}")
    print(f"[+] Alert history saved to: {ALERT_HISTORY_FILE}")
    print(f"[+] Graph image saved to: {GRAPH_IMAGE_FILE}")


if __name__ == "__main__":
    main()
