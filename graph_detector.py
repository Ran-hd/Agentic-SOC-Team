import json
from pathlib import Path
from typing import Any, Dict, List, Generator

import networkx as nx
import matplotlib.pyplot as plt


# ==========================
# CONFIGURATION
# ==========================

PROJECT_DIR = Path("/home/kali/Desktop/fyp")

INPUT_FILE = PROJECT_DIR / "zeek_events.jsonl"
OUTPUT_FILE = PROJECT_DIR / "graph_findings.jsonl"
GRAPH_IMAGE_FILE = PROJECT_DIR / "network_graph.png"


# ==========================
# READ JSONL EVENTS
# ==========================

def read_jsonl(file_path: Path) -> Generator[Dict[str, Any], None, None]:
    """
    Reads zeek_events.jsonl line by line.

    JSONL means:
    each line is one JSON object.
    """

    if not file_path.exists():
        print(f"[!] Input file not found: {file_path}")
        return

    with file_path.open("r", encoding="utf-8", errors="replace") as file:
        for line in file:
            line = line.strip()

            if not line:
                continue

            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                print("[!] Skipped invalid JSON line")


# ==========================
# NODE CREATION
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

        # Connection behavior
        total_connections=0,
        total_bytes_sent=0,
        total_bytes_received=0,

        # DNS behavior
        dns_queries=0,
        failed_dns_queries=0,
        domains=set(),

        # HTTP behavior
        http_requests=0,
        http_hosts=set(),
        http_methods=set(),
        user_agents=set(),

        # General behavior
        ports=set(),
        protocols=set(),

        # Zeek weird.log behavior
        weird_events=0,
        weird_names=set(),
    )


# ==========================
# GRAPH BUILDING
# ==========================

def build_communication_graph() -> nx.DiGraph:
    """
    Builds a directed NetworkX communication graph from Zeek JSON events.

    Directed graph means:

        source IP ---> destination IP

    In Zeek:
    id.orig_h = source/originator IP
    id.resp_h = destination/responder IP

    Nodes = IP addresses
    Edges = communication between IP addresses
    """

    graph = nx.DiGraph()

    for event in read_jsonl(INPUT_FILE):

        log_type = event.get("log_type")

        src_ip = event.get("id.orig_h")
        dst_ip = event.get("id.resp_h")

        if not src_ip or not dst_ip:
            continue

        add_ip_node_if_missing(graph, src_ip)
        add_ip_node_if_missing(graph, dst_ip)

        if not graph.has_edge(src_ip, dst_ip):
            graph.add_edge(
                src_ip,
                dst_ip,
                weight=0,
                log_types=set(),
                ports=set(),
                protocols=set(),
                services=set(),
                bytes_sent=0,
                bytes_received=0,
            )

        src_data = graph.nodes[src_ip]
        edge_data = graph.edges[src_ip, dst_ip]

        # Every event between same source and destination increases edge weight.
        edge_data["weight"] += 1
        edge_data["log_types"].add(log_type)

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

            rcode_name = event.get("rcode_name")
            if rcode_name and rcode_name != "NOERROR":
                src_data["failed_dns_queries"] += 1

        # --------------------------
        # HTTP LOG
        # --------------------------
        elif log_type == "http":
            src_data["http_requests"] += 1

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

            method = event.get("method")
            if method:
                src_data["http_methods"].add(method)

            user_agent = event.get("user_agent")
            if user_agent:
                src_data["user_agents"].add(user_agent)

        # --------------------------
        # WEIRD LOG
        # --------------------------
        elif log_type == "weird":
            src_data["weird_events"] += 1

            weird_name = event.get("name")
            if weird_name:
                src_data["weird_names"].add(weird_name)

    return graph


# ==========================
# ANOMALY SCORING
# ==========================

def severity_from_score(score: int) -> str:
    """
    Converts numeric anomaly score into severity label.
    """

    if score >= 10:
        return "high"
    elif score >= 6:
        return "medium"
    elif score >= 3:
        return "low"
    else:
        return "info"


def score_node(graph: nx.DiGraph, node: str) -> Dict[str, Any]:
    """
    Scores one node/device using graph metrics + Zeek behavior features.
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

    weird_events = node_data["weird_events"]

    score = 0
    reasons: List[str] = []

    # --------------------------
    # GRAPH RULES
    # --------------------------

    if out_degree > 20:
        score += 3
        reasons.append(f"High out-degree: contacted {out_degree} unique destination IPs")

    if weighted_out_degree > 50:
        score += 3
        reasons.append(f"High weighted out-degree: {weighted_out_degree} outgoing events")

    if in_degree > 20:
        score += 2
        reasons.append(f"High in-degree: contacted by {in_degree} unique source IPs")

    # --------------------------
    # PORT / PROTOCOL RULES
    # --------------------------

    if unique_ports > 10:
        score += 2
        reasons.append(f"Used many destination ports: {unique_ports}")

    if protocols_count > 3:
        score += 1
        reasons.append(f"Used many protocols: {protocols_count}")

    # --------------------------
    # DNS RULES
    # --------------------------

    if dns_queries > 50:
        score += 3
        reasons.append(f"High number of DNS queries: {dns_queries}")

    if unique_domains > 30:
        score += 3
        reasons.append(f"Queried many unique domains: {unique_domains}")

    if failed_dns_queries > 10:
        score += 3
        reasons.append(f"High failed DNS queries: {failed_dns_queries}")

    # --------------------------
    # HTTP RULES
    # --------------------------

    if http_requests > 50:
        score += 2
        reasons.append(f"High number of HTTP requests: {http_requests}")

    if unique_http_hosts > 20:
        score += 2
        reasons.append(f"Contacted many HTTP hosts: {unique_http_hosts}")

    if unique_user_agents > 5:
        score += 2
        reasons.append(f"Used many different HTTP user agents: {unique_user_agents}")

    # --------------------------
    # DATA VOLUME RULES
    # --------------------------

    if total_bytes_sent > 5_000_000:
        score += 4
        reasons.append(f"Large amount of data sent: {total_bytes_sent} bytes")

    if total_bytes_received > 20_000_000:
        score += 2
        reasons.append(f"Large amount of data received: {total_bytes_received} bytes")

    # --------------------------
    # ZEEK WEIRD RULES
    # --------------------------

    if weird_events > 5:
        score += 3
        reasons.append(f"Multiple Zeek weird events: {weird_events}")

    severity = severity_from_score(score)

    return {
        "node": node,
        "detector_type": "networkx_graph_detector_v1",
        "anomaly_score": score,
        "severity": severity,
        "reasons": reasons,

        "graph_metrics": {
            "out_degree": out_degree,
            "in_degree": in_degree,
            "weighted_out_degree": weighted_out_degree,
            "weighted_in_degree": weighted_in_degree,
        },

        "behavior_features": {
            "total_connections": total_connections,
            "unique_destination_ips": out_degree,
            "unique_ports": unique_ports,
            "protocols_count": protocols_count,

            "dns_queries": dns_queries,
            "unique_domains": unique_domains,
            "failed_dns_queries": failed_dns_queries,

            "http_requests": http_requests,
            "unique_http_hosts": unique_http_hosts,
            "unique_user_agents": unique_user_agents,

            "weird_events": weird_events,

            "total_bytes_sent": total_bytes_sent,
            "total_bytes_received": total_bytes_received,
        },

        "neighbors": {
            "outgoing_destinations": list(graph.successors(node)),
            "incoming_sources": list(graph.predecessors(node)),
        }
    }


# ==========================
# JSON SAFE CONVERSION
# ==========================

def make_json_safe(value: Any) -> Any:
    """
    Converts Python objects that JSON cannot understand into JSON-safe objects.

    Example:
    set({"dns", "conn"}) becomes ["conn", "dns"]
    """

    if isinstance(value, set):
        return sorted(list(value))

    if isinstance(value, dict):
        return {key: make_json_safe(val) for key, val in value.items()}

    if isinstance(value, list):
        return [make_json_safe(item) for item in value]

    return value


def graph_to_json_safe(graph: nx.DiGraph) -> Dict[str, Any]:
    """
    Converts the NetworkX graph into JSON-safe nodes and edges.
    """

    nodes = []

    for node, data in graph.nodes(data=True):
        nodes.append({
            "id": node,
            "attributes": make_json_safe(data)
        })

    edges = []

    for source, target, data in graph.edges(data=True):
        edges.append({
            "source": source,
            "target": target,
            "attributes": make_json_safe(data)
        })

    return {
        "nodes": nodes,
        "edges": edges
    }


# ==========================
# VISUALIZATION
# ==========================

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

    # spring_layout tries to place connected nodes near each other.
    # seed makes the layout stable between runs.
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
        alpha=0.85
    )

    nx.draw_networkx_edges(
        graph,
        position,
        arrows=True,
        arrowstyle="->",
        arrowsize=15,
        width=edge_widths,
        alpha=0.6
    )

    nx.draw_networkx_labels(
        graph,
        position,
        font_size=8
    )

    plt.title("Network Communication Graph - Zeek Logs")
    plt.axis("off")
    plt.tight_layout()
    plt.savefig(GRAPH_IMAGE_FILE, dpi=300)
    plt.close()

    print(f"[+] Graph visualization saved to: {GRAPH_IMAGE_FILE}")


# ==========================
# SAVE RESULTS
# ==========================

def save_results(findings: List[Dict[str, Any]], graph: nx.DiGraph) -> None:
    """
    Saves:
    1. graph summary
    2. graph nodes and edges
    3. anomaly findings per node
    """

    graph_json = graph_to_json_safe(graph)

    with OUTPUT_FILE.open("w", encoding="utf-8") as output:

        output.write(json.dumps({
            "type": "graph_summary",
            "detector": "networkx_graph_detector_v1",
            "total_nodes": graph.number_of_nodes(),
            "total_edges": graph.number_of_edges(),
            "graph": graph_json
        }, ensure_ascii=False) + "\n")

        for finding in findings:
            output.write(json.dumps({
                "type": "node_finding",
                **finding
            }, ensure_ascii=False) + "\n")


# ==========================
# MAIN
# ==========================

def main() -> None:
    print("[+] Starting NetworkX graph detector")
    print(f"[+] Reading events from: {INPUT_FILE}")
    print(f"[+] Writing findings to: {OUTPUT_FILE}")
    print(f"[+] Graph image will be saved to: {GRAPH_IMAGE_FILE}")
    print()

    graph = build_communication_graph()

    print("[+] Graph created")
    print(f"    Nodes: {graph.number_of_nodes()}")
    print(f"    Edges: {graph.number_of_edges()}")
    print()

    visualize_graph(graph)
    print()

    findings = []

    for node in graph.nodes():
        finding = score_node(graph, node)
        findings.append(finding)

        print("=" * 60)
        print(f"Node: {node}")
        print(f"Severity: {finding['severity']}")
        print(f"Score: {finding['anomaly_score']}")
        print(f"Out-degree: {finding['graph_metrics']['out_degree']}")
        print(f"In-degree: {finding['graph_metrics']['in_degree']}")

        if finding["reasons"]:
            print("Reasons:")
            for reason in finding["reasons"]:
                print(f" - {reason}")
        else:
            print("Reasons: No suspicious behavior detected")

    save_results(findings, graph)

    print()
    print("[+] Detection finished")
    print(f"[+] Results saved to: {OUTPUT_FILE}")
    print(f"[+] Graph image saved to: {GRAPH_IMAGE_FILE}")


if __name__ == "__main__":
    main()