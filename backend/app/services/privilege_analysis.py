from dataclasses import dataclass
from typing import List

from app.services.chain_analysis import ICCChain
from app.services.manifest import ExportedStatus


@dataclass
class PrivilegeCandidate:
    candidate_id: str
    chain_order: int
    chain_nodes: List[str]
    chain_edges: List[str]
    source_package: str
    target_privileged_package: str
    target_privileged_component: str
    relevant_requested_permissions: List[str]
    relevant_component_permissions: List[str]
    exported_status: str
    matched_actions: List[str]
    matched_categories: List[str]
    matched_data: List[str]
    reasoning: str
    uncertainty_limitations: str


def analyze_privileges(chains: List[ICCChain]) -> List[PrivilegeCandidate]:
    """
    Detect structural privilege-escalation candidates from ICC chains.
    """
    candidates = []
    candidate_counter = 1

    for chain in chains:
        source_node = chain.nodes[0]
        target_node = chain.nodes[-1]

        if source_node.package == target_node.package:
            # We want cross-app privilege escalation.
            # Technically A -> B -> A could be something, but usually it's A -> B.
            # If the ultimate target is the same app, it's not gaining new permissions.
            continue

        source_perms = set(source_node.application_permissions)
        target_perms = set(target_node.application_permissions)

        elevated_perms = target_perms - source_perms

        if not elevated_perms:
            # Target app has no permissions that source app doesn't already have.
            continue

        # Find the entry edge into the target app
        target_entry_edge = None
        for edge in chain.edges:
            if edge.target_node.package == target_node.package and edge.source_node.package != target_node.package:
                target_entry_edge = edge
                break

        if not target_entry_edge:
            continue

        entry_node = target_entry_edge.target_node

        if entry_node.exported == ExportedStatus.FALSE:
            continue

        entry_perm = entry_node.required_permission
        if entry_perm and entry_perm not in source_perms:
            # The entry component is protected by a permission the source lacks.
            continue

        actions = []
        categories = []
        data_schemes = []
        for edge in chain.edges:
            for f in edge.target_node.component_record.intent_filters:
                actions.extend(f.actions)
                categories.extend(f.categories)
                for d in f.data:
                    if d.scheme:
                        data_schemes.append(d.scheme)

        uncertainty = (
            "Static evidence only; does not prove runtime execution, "
            "data flow, or successful exploit. "
            "The target application requests elevated permissions, but manifest "
            "analysis cannot prove that the specific entry component exercises these capabilities "
            "or exposes them to the caller. "
        )
        if entry_node.exported == ExportedStatus.UNKNOWN:
            uncertainty += "Exported status could not be established from the manifest. "

        reasoning = (
            f"Potential structural privilege-escalation candidate: application {source_node.package} "
            f"may reach exported component {entry_node.component_name}, which belongs to an application declaring "
            f"privileged permission(s), through an ICC chain of order {chain.order}."
        )

        candidate = PrivilegeCandidate(
            candidate_id=f"CAND-{candidate_counter}",
            chain_order=chain.order,
            chain_nodes=[n.id for n in chain.nodes],
            chain_edges=[f"{e.source_node.id} -> {e.target_node.id}" for e in chain.edges],
            source_package=source_node.package,
            target_privileged_package=target_node.package,
            target_privileged_component=target_node.component_name,
            relevant_requested_permissions=list(elevated_perms),
            relevant_component_permissions=[entry_perm] if entry_perm else [],
            exported_status=entry_node.exported.value,
            matched_actions=list(set(actions)),
            matched_categories=list(set(categories)),
            matched_data=list(set(data_schemes)),
            reasoning=reasoning,
            uncertainty_limitations=uncertainty
        )
        candidates.append(candidate)
        candidate_counter += 1

    return candidates
