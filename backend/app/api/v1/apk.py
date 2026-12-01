from fastapi import APIRouter, HTTPException, status
from typing import Dict, Any

from app.services.orchestrator import get_analysis_result, is_safe_id
from app.services.plain_summary import build_single_apk_plain_summary

router = APIRouter(prefix="/api/v1/apk", tags=["apk"])

def _get_result_or_404(apk_id: str) -> Dict[str, Any]:
    if not is_safe_id(apk_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid APK ID format.",
        )
    result = get_analysis_result(apk_id)
    if not result:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Analysis results for APK {apk_id} not found."
        )
    if "plain_summary" not in result:
        result["plain_summary"] = build_single_apk_plain_summary(result)
    return result

@router.get("/{apk_id}")
async def get_full_analysis(apk_id: str) -> Dict[str, Any]:
    return _get_result_or_404(apk_id)

@router.get("/{apk_id}/manifest")
async def get_manifest(apk_id: str) -> Dict[str, Any]:
    res = _get_result_or_404(apk_id)
    return res.get("manifest") or {}

@router.get("/{apk_id}/permissions")
async def get_permissions(apk_id: str) -> Dict[str, Any]:
    res = _get_result_or_404(apk_id)
    return res.get("permissions") or {}

@router.get("/{apk_id}/components")
async def get_components(apk_id: str) -> Dict[str, Any]:
    res = _get_result_or_404(apk_id)
    return res.get("components") or {}

@router.get("/{apk_id}/icc")
async def get_icc(apk_id: str) -> Dict[str, Any]:
    res = _get_result_or_404(apk_id)
    return {
        "manifest_icc": res.get("manifest_icc") or {},
        "code_icc": res.get("code_icc") or {}
    }

@router.get("/{apk_id}/escalation")
async def get_escalation(apk_id: str) -> Dict[str, Any]:
    res = _get_result_or_404(apk_id)
    return {
        "chains": res.get("chains") or [],
        "privilege_candidates": res.get("privilege_candidates") or []
    }

@router.get("/{apk_id}/privacy")
async def get_privacy(apk_id: str) -> Dict[str, Any]:
    res = _get_result_or_404(apk_id)
    return res.get("privacy_findings") or {}

@router.get("/{apk_id}/sdk")
async def get_sdk(apk_id: str) -> Dict[str, Any]:
    res = _get_result_or_404(apk_id)
    return res.get("sdk_findings") or {}

@router.get("/{apk_id}/score")
async def get_score(apk_id: str) -> Dict[str, Any]:
    res = _get_result_or_404(apk_id)
    return res.get("risk_assessment") or {}

from fastapi.responses import Response
from app.services.pdf_generator import PDFReportGenerator

@router.get('/{apk_id}/report')
async def get_report(apk_id: str):
    res = _get_result_or_404(apk_id)
    generator = PDFReportGenerator()
    pdf_bytes = generator.generate_single_apk_report(res)
    return Response(content=pdf_bytes, media_type='application/pdf', headers={'Content-Disposition': f'attachment; filename={apk_id}_report.pdf'})
