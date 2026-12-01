from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from app.services.analyzer import AnalysisResult

from app.services.icc_code_analysis import ICCCodeAnalysisResult, CodeLevelICCEvidence, TargetResolution
from app.services.intent_matching import check_manifest_compatibility, ManifestCompatibilityResult
from app.services.manifest import ComponentRecord, ComponentType, ExportedStatus



@dataclass
class GraphNode:
    package: str
    component_name: str
    component_type: ComponentType
    exported: ExportedStatus
    required_permission: Optional[str]
    application_permissions: list[str]
    component_record: ComponentRecord

    @property
    def id(self) -> str:
        return f"{self.package}/{self.component_name}"


@dataclass
class ManifestCompatibility:
    source_candidate: GraphNode
    target_component: GraphNode
    compatibility_result: ManifestCompatibilityResult
    uncertainty: str = "Manifest filters only indicate what components receive, not what they send."


@dataclass
class ICCEdge:
    source_node: GraphNode
    target_node: GraphNode
    reachability_status: str
    code_evidence: Optional[CodeLevelICCEvidence]
    manifest_matching_evidence: Optional[str]


@dataclass
class ICCGraph:
    nodes: Dict[str, GraphNode] = field(default_factory=dict)
    edges: List[ICCEdge] = field(default_factory=list)
    manifest_compatibilities: List[ManifestCompatibility] = field(default_factory=list)
    unresolved_outbound_evidence: List[CodeLevelICCEvidence] = field(default_factory=list)

    def add_node(self, node: GraphNode):
        self.nodes[node.id] = node


def build_icc_graph(analyses: List[AnalysisResult], code_analyses: Optional[Dict[str, ICCCodeAnalysisResult]] = None) -> ICCGraph:
    graph = ICCGraph()
    if code_analyses is None:
        code_analyses = {}

    for analysis in analyses:
        if analysis.status != "ok" or not analysis.manifest or not analysis.components or not analysis.permissions:
            continue

        package = analysis.manifest.package or "unknown_package"
        app_perms = analysis.permissions.unique_names

        for comp in analysis.components.all_components:
            node = GraphNode(
                package=package,
                component_name=comp.name,
                component_type=comp.component_type,
                exported=comp.exported,
                required_permission=comp.permission,
                application_permissions=app_perms,
                component_record=comp
            )
            graph.add_node(node)

    nodes_list = list(graph.nodes.values())

    # 1. Manifest Compatibility (not edges)
    for source in nodes_list:
        for target in nodes_list:
            if source.id == target.id:
                continue

            is_cross_app = source.package != target.package
            if is_cross_app and target.exported == ExportedStatus.FALSE:
                continue

            # Check all pairs of intent filters between the components
            best_res = ManifestCompatibilityResult.NON_MATCH
            if source.component_record.intent_filters and target.component_record.intent_filters:
                for s_filter in source.component_record.intent_filters:
                    for t_filter in target.component_record.intent_filters:
                        res = check_manifest_compatibility(s_filter, t_filter)
                        if res == ManifestCompatibilityResult.MATCH:
                            best_res = ManifestCompatibilityResult.MATCH
                            break
                        elif res == ManifestCompatibilityResult.INSUFFICIENT_INFORMATION:
                            best_res = ManifestCompatibilityResult.INSUFFICIENT_INFORMATION
                    if best_res == ManifestCompatibilityResult.MATCH:
                        break
            else:
                best_res = ManifestCompatibilityResult.INSUFFICIENT_INFORMATION

            if best_res != ManifestCompatibilityResult.NON_MATCH:
                graph.manifest_compatibilities.append(
                    ManifestCompatibility(
                        source_candidate=source,
                        target_component=target,
                        compatibility_result=best_res
                    )
                )

    # 2. Directed Edges from Code Evidence
    for package, code_result in code_analyses.items():
        if code_result.status != "ok":
            continue

        for evidence in code_result.evidence:
            # We don't have exact component matching guarantees from bytecode all the time, 
            # so we'll try to find the node. If unresolved, it's unresolved outbound.
            source_node = None
            if evidence.source_component:
                source_id = f"{package}/{evidence.source_component}"
                source_node = graph.nodes.get(source_id)
                if not source_node:
                    # Look for inner classes or similar
                    for n in nodes_list:
                        if n.package == package and evidence.source_component.startswith(n.component_name):
                            source_node = n
                            break

            if not source_node:
                # Assign to any component in the source package if we can't find exact
                for n in nodes_list:
                    if n.package == package:
                        source_node = n
                        break
                        
            if not source_node:
                continue

            if evidence.target_resolution == TargetResolution.EXPLICIT_COMPONENT:
                target_id = f"{evidence.target_package}/{evidence.target_component}"
                target_node = graph.nodes.get(target_id)
                if target_node:
                    is_cross = source_node.package != target_node.package
                    if is_cross and target_node.exported == ExportedStatus.FALSE:
                        continue
                        
                    graph.edges.append(ICCEdge(
                        source_node=source_node,
                        target_node=target_node,
                        reachability_status="STATIC_CANDIDATE",
                        code_evidence=evidence,
                        manifest_matching_evidence="Explicit component target"
                    ))
                else:
                    graph.unresolved_outbound_evidence.append(evidence)
                    
            elif evidence.target_resolution == TargetResolution.EXPLICIT_PACKAGE:
                matched_any = False
                for target_node in nodes_list:
                    if target_node.package == evidence.target_package:
                        is_cross = source_node.package != target_node.package
                        if is_cross and target_node.exported == ExportedStatus.FALSE:
                            continue
                        
                        graph.edges.append(ICCEdge(
                            source_node=source_node,
                            target_node=target_node,
                            reachability_status="STATIC_CANDIDATE",
                            code_evidence=evidence,
                            manifest_matching_evidence="Explicit package match (ambiguous component)"
                        ))
                        matched_any = True
                        
                if not matched_any:
                    graph.unresolved_outbound_evidence.append(evidence)

            elif evidence.target_resolution == TargetResolution.IMPLICIT:
                matched_any = False
                for target_node in nodes_list:
                    if target_node.id == source_node.id:
                        continue
                        
                    is_cross = source_node.package != target_node.package
                    if is_cross and target_node.exported == ExportedStatus.FALSE:
                        continue
                        
                    match = False
                    for f in target_node.component_record.intent_filters:
                        if evidence.intent_action and evidence.intent_action in f.actions:
                            match = True
                            break
                            
                    if match:
                        graph.edges.append(ICCEdge(
                            source_node=source_node,
                            target_node=target_node,
                            reachability_status="STATIC_CANDIDATE",
                            code_evidence=evidence,
                            manifest_matching_evidence=f"Matched action: {evidence.intent_action}"
                        ))
                        matched_any = True
                
                if not matched_any:
                    graph.unresolved_outbound_evidence.append(evidence)
            else:
                graph.unresolved_outbound_evidence.append(evidence)

    return graph
