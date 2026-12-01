from dataclasses import dataclass
from typing import List, Dict

from app.services.icc_graph import ICCGraph, GraphNode, ICCEdge


@dataclass
class ICCChain:
    order: int
    nodes: List[GraphNode]
    edges: List[ICCEdge]
    packages: List[str]
    components: List[str]

    @property
    def id(self) -> str:
        return " -> ".join(n.id for n in self.nodes)


def discover_chains(graph: ICCGraph, max_order: int = 4) -> List[ICCChain]:
    """
    Discover higher-order ICC chains up to max_order using deterministic traversal.
    order 1: A -> B
    order 2: A -> B -> C
    """
    chains = []
    adj: Dict[str, List[ICCEdge]] = {node_id: [] for node_id in graph.nodes}
    for edge in graph.edges:
        adj[edge.source_node.id].append(edge)

    def dfs(current_node: GraphNode, current_path_nodes: List[GraphNode], current_path_edges: List[ICCEdge]):
        order = len(current_path_edges)

        if order > 0:
            chain = ICCChain(
                order=order,
                nodes=list(current_path_nodes),
                edges=list(current_path_edges),
                packages=[n.package for n in current_path_nodes],
                components=[n.component_name for n in current_path_nodes]
            )
            chains.append(chain)

        if order >= max_order:
            return

        visited_ids = set(n.id for n in current_path_nodes)

        for edge in adj[current_node.id]:
            target = edge.target_node
            # Prevent cycles
            if target.id in visited_ids:
                continue

            current_path_nodes.append(target)
            current_path_edges.append(edge)

            dfs(target, current_path_nodes, current_path_edges)

            current_path_nodes.pop()
            current_path_edges.pop()

    # Sort nodes for deterministic traversal
    for node_id in sorted(graph.nodes.keys()):
        node = graph.nodes[node_id]
        dfs(node, [node], [])

    # Deduplicate
    unique_chains = {}
    for c in chains:
        if c.id not in unique_chains:
            unique_chains[c.id] = c

    return list(unique_chains.values())
