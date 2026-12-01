import json
import re
import shutil
import uuid
from typing import Any, Dict, List

from fastapi import APIRouter, HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.responses import Response
from pydantic import BaseModel

from app.config import REPORTS_DIR, UPLOAD_DIR
from app.services.analyzer import AnalysisResult, analyse_apk
from app.services.extraction import validate_and_extract
from app.services.icc_code_analysis import ICCCodeAnalysisResult
from app.services.multi_apk_analyzer import MultiApkResult, analyze_multiple_apks
from app.services.orchestrator import is_safe_id
from app.services.pdf_generator import PDFReportGenerator
from app.services.plain_summary import (
    build_multi_apk_plain_summary,
    build_single_apk_plain_summary,
)

router = APIRouter(prefix="/api/v1/research/multi-apk", tags=["multi-apk"])

REPORTS_DIR.mkdir(parents=True, exist_ok=True)


class MultiApkRequest(BaseModel):
    apk_ids: List[str]


# In-memory cache backed by JSON files under REPORTS_DIR
MULTI_APK_RESULTS_CACHE: Dict[str, Dict[str, Any]] = {}

_SAFE_REPORT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _serialize_multi_apk_result(
    app_summaries: List[Dict[str, Any]],
    multi_result: MultiApkResult,
) -> Dict[str, Any]:
    """Convert MultiApkResult dataclasses into frontend- and PDF-ready JSON."""
    graph = multi_result.graph

    serialized_nodes = [
        {
            "id": node.id,
            "label": f"{node.package}\n{node.component_name.split('.')[-1]}",
            "package": node.package,
            "component_name": node.component_name,
            "component_type": node.component_type.value
            if hasattr(node.component_type, "value")
            else str(node.component_type),
            "exported": node.exported.value
            if hasattr(node.exported, "value")
            else str(node.exported),
            "required_permission": node.required_permission,
            "type": "component",
        }
        for node in graph.nodes.values()
    ]

    serialized_edges = [
        {
            "source": edge.source_node.id,
            "target": edge.target_node.id,
            "source_package": edge.source_node.package,
            "target_package": edge.target_node.package,
            "reachability_status": edge.reachability_status,
            "intent_action": (edge.code_evidence.intent_action if edge.code_evidence else None)
            or edge.manifest_matching_evidence
            or "",
            "target_resolution": (
                edge.code_evidence.target_resolution.value
                if edge.code_evidence and hasattr(edge.code_evidence.target_resolution, "value")
                else None
            ),
            "manifest_matching_evidence": edge.manifest_matching_evidence,
            "is_cross_app": edge.source_node.package != edge.target_node.package,
        }
        for edge in graph.edges
    ]

    serialized_chains = [
        {
            "id": chain.id,
            "order": chain.order,
            "apps": chain.packages,
            "packages": chain.packages,
            "components": chain.components,
            "hops": [n.id for n in chain.nodes],
        }
        for chain in multi_result.chains
    ]

    serialized_candidates = [
        {
            "id": cand.candidate_id,
            "candidate_id": cand.candidate_id,
            "chain_order": cand.chain_order,
            "chain_nodes": cand.chain_nodes,
            "chain_edges": cand.chain_edges,
            "source_app": cand.source_package,
            "source_package": cand.source_package,
            "target_app": cand.target_privileged_package,
            "target_privileged_package": cand.target_privileged_package,
            "target_component": cand.target_privileged_component,
            "target_privileged_component": cand.target_privileged_component,
            "relevant_requested_permissions": cand.relevant_requested_permissions,
            "relevant_component_permissions": cand.relevant_component_permissions,
            "exported_status": cand.exported_status,
            "matched_actions": cand.matched_actions,
            "matched_categories": cand.matched_categories,
            "matched_data": cand.matched_data,
            "reasoning": cand.reasoning,
            "uncertainty_limitations": cand.uncertainty_limitations,
        }
        for cand in multi_result.findings
    ]

    payload = {
        "status": "completed",
        "applications": app_summaries,
        "graph": {
            "nodes": serialized_nodes,
            "edges": serialized_edges,
            "nodes_count": len(serialized_nodes),
            "edges_count": len(serialized_edges),
            "cross_app_edges_count": sum(1 for e in serialized_edges if e["is_cross_app"]),
            "manifest_compatibilities_count": len(graph.manifest_compatibilities),
            "unresolved_outbound_count": len(graph.unresolved_outbound_evidence),
        },
        "chains": serialized_chains,
        "privilege_candidates": serialized_candidates,
        "errors": multi_result.errors,
    }
    payload["plain_summary"] = build_multi_apk_plain_summary(payload)
    return payload


def _persist_multi_report(report_id: str, data: Dict[str, Any]) -> None:
    MULTI_APK_RESULTS_CACHE[report_id] = data
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    report_path = REPORTS_DIR / f"multi_{report_id}.json"
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(jsonable_encoder(data), f, indent=2)


def _load_multi_report(report_id: str) -> Dict[str, Any] | None:
    if not _SAFE_REPORT_ID_RE.match(report_id):
        return None
    cached = MULTI_APK_RESULTS_CACHE.get(report_id)
    if cached:
        return cached
    report_path = REPORTS_DIR / f"multi_{report_id}.json"
    if not report_path.exists():
        return None
    try:
        with open(report_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        MULTI_APK_RESULTS_CACHE[report_id] = data
        return data
    except Exception:
        return None


@router.post("")
def analyze_multi_apks(request: MultiApkRequest) -> Dict[str, Any]:
    if not request.apk_ids:
        raise HTTPException(status_code=400, detail="No APK IDs provided.")

    analyses: List[AnalysisResult] = []
    code_analyses: Dict[str, ICCCodeAnalysisResult] = {}
    app_summaries: List[Dict[str, Any]] = []

    seen_packages = set()

    for apk_id in request.apk_ids:
        if not is_safe_id(apk_id):
            raise HTTPException(status_code=400, detail=f"Invalid APK ID format: {apk_id}")
        apk_path = UPLOAD_DIR / f"{apk_id}.apk"
        if not apk_path.exists():
            raise HTTPException(status_code=404, detail=f"APK {apk_id} not found.")

        extraction = validate_and_extract(apk_path)
        if extraction.status != "ok" or not extraction.extraction_dir:
            raise HTTPException(
                status_code=400,
                detail=f"Extraction failed for {apk_id}: {extraction.error}",
            )

        try:
            analysis_result = analyse_apk(extraction.extraction_dir)
            if analysis_result.status != "ok":
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid APK ({apk_id}): {analysis_result.error or analysis_result.status}",
                )

            pkg = (
                analysis_result.manifest.package
                if analysis_result.manifest and analysis_result.manifest.package
                else f"unknown_{apk_id}"
            )
            if pkg in seen_packages:
                raise HTTPException(
                    status_code=400,
                    detail=f"Duplicate application package '{pkg}' detected. Please upload distinct APKs.",
                )
            seen_packages.add(pkg)
            analyses.append(analysis_result)
            if analysis_result.code_icc and analysis_result.code_icc.status == "ok":
                code_analyses[pkg] = analysis_result.code_icc

            risk_score: Any = "N/A"
            severity_label = "UNKNOWN"
            if analysis_result.risk_assessment:
                risk_score = getattr(analysis_result.risk_assessment, "overall_score", "N/A")
                severity_label = getattr(analysis_result.risk_assessment, "severity_label", "UNKNOWN")

            components_count = (
                len(analysis_result.components.all_components)
                if analysis_result.components
                else 0
            )
            permissions_count = (
                analysis_result.permissions.count if analysis_result.permissions else 0
            )

            single_summary = build_single_apk_plain_summary(jsonable_encoder(analysis_result))
            s_reasons = single_summary.get("reasons") or []
            if single_summary.get("dangerous_permissions_count", 0) > 0 and s_reasons:
                highlight = s_reasons[0]
                if len(s_reasons) >= 3 and "restricted" not in s_reasons[-1].lower():
                    highlight = f"{highlight} {s_reasons[-1]}"
            elif len(s_reasons) >= 3:
                highlight = s_reasons[-1]
            else:
                highlight = s_reasons[0] if s_reasons else ""

            app_summaries.append(
                {
                    "apk_id": apk_id,
                    "package_name": pkg,
                    "risk_score": risk_score,
                    "severity_label": severity_label,
                    "verdict": single_summary.get("verdict", "UNKNOWN"),
                    "summary_reason": highlight,
                    "components_count": components_count,
                    "permissions_count": permissions_count,
                }
            )
        finally:
            if extraction.extraction_dir and extraction.extraction_dir.exists():
                shutil.rmtree(extraction.extraction_dir, ignore_errors=True)

    multi_result = analyze_multiple_apks(
        analyses=analyses,
        code_analyses=code_analyses,
    )

    response_data = _serialize_multi_apk_result(app_summaries, multi_result)
    report_id = uuid.uuid4().hex
    response_data["report_id"] = report_id
    _persist_multi_report(report_id, response_data)

    return response_data


@router.get("/{report_id}")
def get_multi_report_data(report_id: str) -> Dict[str, Any]:
    data = _load_multi_report(report_id)
    if not data:
        raise HTTPException(status_code=404, detail="Report not found")
    if "plain_summary" not in data:
        data["plain_summary"] = build_multi_apk_plain_summary(data)
    return data


@router.get("/{report_id}/report")
def get_multi_report(report_id: str):
    data = _load_multi_report(report_id)
    if not data:
        raise HTTPException(status_code=404, detail="Report not found")

    generator = PDFReportGenerator()
    pdf_bytes = generator.generate_multi_apk_report(jsonable_encoder(data))
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=multi_apk_{report_id}_report.pdf"},
    )
