"""
Behavior Call Graph Builder Module.
Constructs Application Behavior Graphs using NetworkX modeling permissions,
sensitive API calls, intents, and sinks to capture relational structural semantics.
"""

from typing import Dict, Any, List, Tuple
import networkx as nx
import numpy as np
from app.core.config import settings

def build_behavior_graph(
    package_name: str,
    permissions: List[str],
    sensitive_apis: List[str],
    dynamic_indicators: Dict[str, Any]
) -> nx.DiGraph:
    """
    Constructs a directed behavior graph where:
    - Root node: Application
    - Intermediate nodes: Permissions & API Calls
    - Terminal nodes: Sensitive Sinks / Extortion Actions
    """
    G = nx.DiGraph()

    # 1. Root Application Node
    app_node = f"APP:{package_name}"
    G.add_node(app_node, node_type="application", label=package_name)

    # 2. Permission Nodes and Edges
    for perm in permissions:
        short_perm = perm.split('.')[-1]
        p_node = f"PERM:{short_perm}"
        G.add_node(p_node, node_type="permission", label=short_perm)
        G.add_edge(app_node, p_node, relation="declares_permission")

    # 3. Sensitive API Nodes
    for api in sensitive_apis:
        short_api = api.split(';->')[-1].replace('<init>', 'init')
        a_node = f"API:{short_api}"
        G.add_node(a_node, node_type="api_call", label=short_api)
        G.add_edge(app_node, a_node, relation="invokes_api")

        # Connect Permissions to relevant APIs (Correlation edges)
        if "Cipher" in short_api or "renameTo" in short_api:
            if "PERM:WRITE_EXTERNAL_STORAGE" in G:
                G.add_edge("PERM:WRITE_EXTERNAL_STORAGE", a_node, relation="enables")
            if "PERM:MANAGE_EXTERNAL_STORAGE" in G:
                G.add_edge("PERM:MANAGE_EXTERNAL_STORAGE", a_node, relation="enables")

        if "lockNow" in short_api or "resetPassword" in short_api:
            if "PERM:BIND_DEVICE_ADMIN" in G:
                G.add_edge("PERM:BIND_DEVICE_ADMIN", a_node, relation="authorizes")

        if "TYPE_APPLICATION_OVERLAY" in short_api:
            if "PERM:SYSTEM_ALERT_WINDOW" in G:
                G.add_edge("PERM:SYSTEM_ALERT_WINDOW", a_node, relation="authorizes")

    # 4. Behavioral Sink Nodes (Extortion impacts)
    if dynamic_indicators.get("average_write_entropy", 0) > 7.5:
        sink_node = "SINK:Data_Encryption"
        G.add_node(sink_node, node_type="extortion_sink", label="Mass File Encryption")
        for node in G.nodes():
            if "Cipher" in node or "renameTo" in node:
                G.add_edge(node, sink_node, relation="causes")

    if dynamic_indicators.get("device_admin_locked", False) or dynamic_indicators.get("overlay_created", False):
        sink_node = "SINK:Device_Lock"
        G.add_node(sink_node, node_type="extortion_sink", label="Screen Lockout")
        for node in G.nodes():
            if "lockNow" in node or "OVERLAY" in node:
                G.add_edge(node, sink_node, relation="causes")

    return G

def extract_graph_topological_metrics(G: nx.DiGraph) -> Dict[str, Any]:
    """Extracts structural topological metrics from the behavior graph."""
    num_nodes = G.number_of_nodes()
    num_edges = G.number_of_edges()
    density = nx.density(G) if num_nodes > 1 else 0.0

    # In-degree / Out-degree centrality
    out_degree = dict(G.out_degree())
    max_out_node = max(out_degree, key=out_degree.get) if out_degree else "None"

    # Count node types
    node_types = {}
    for _, data in G.nodes(data=True):
        t = data.get("node_type", "unknown")
        node_types[t] = node_types.get(t, 0) + 1

    return {
        "num_nodes": num_nodes,
        "num_edges": num_edges,
        "density": round(density, 4),
        "hub_node": max_out_node,
        "node_type_counts": node_types,
        "is_connected": nx.is_weakly_connected(G) if num_nodes > 0 else False
    }
