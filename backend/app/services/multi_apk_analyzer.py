from dataclasses import dataclass
from typing import List, Dict, Optional

from app.services.analyzer import AnalysisResult
from app.services.icc_code_analysis import ICCCodeAnalysisResult
from app.services.chain_analysis import ICCChain, discover_chains
from app.services.icc_graph import ICCGraph, build_icc_graph
from app.services.privilege_analysis import PrivilegeCandidate, analyze_privileges


@dataclass
class MultiApkResult:
    applications: List[str]
    graph: ICCGraph
    edges_count: int
    chains: List[ICCChain]
    findings: List[PrivilegeCandidate]
    errors: List[str]


def analyze_multiple_apks(
    analyses: List[AnalysisResult], 
    code_analyses: Optional[Dict[str, ICCCodeAnalysisResult]] = None,
    max_order: int = 4
) -> MultiApkResult:
    """
    Run multi-APK ICC graph analysis, chain discovery, and privilege escalation candidate detection.
    """
    errors = []
    apps = []

    for idx, analysis in enumerate(analyses):
        if analysis.status != "ok":
            errors.append(f"Analysis {idx} has non-ok status: {analysis.status} - {analysis.error}")
        elif analysis.manifest and analysis.manifest.package:
            apps.append(analysis.manifest.package)

    graph = build_icc_graph(analyses, code_analyses)
    chains = discover_chains(graph, max_order=max_order)
    findings = analyze_privileges(chains)

    return MultiApkResult(
        applications=apps,
        graph=graph,
        edges_count=len(graph.edges),
        chains=chains,
        findings=findings,
        errors=errors
    )
