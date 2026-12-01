"""
SecureAPK — Unified APK Analyzer
Block 1.

Single entry point that accepts an extracted APK directory and returns a
structured AnalysisResult containing manifest, permissions, components, and
manifest-level ICC surface information.

Later SecureAPK blocks (privilege escalation, SDK, privacy, risk scoring)
will extend this analyzer by adding further result fields rather than
replacing it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, List, TYPE_CHECKING

from app.services.components  import ComponentsResult,  analyse_components
from app.services.icc         import ICCResult,          analyse_icc_surface
from app.services.manifest    import ManifestResult,     analyse_manifest
from app.services.permissions import PermissionsResult,  analyse_permissions

from app.services.icc_code_analysis import ICCCodeAnalysisResult, analyze_code_for_icc
from app.services.sdk_analysis import SDKResult, analyze_sdks
from app.services.privacy_analysis import PrivacyResult, analyze_privacy
from app.services.security_analysis import SecurityResult, analyze_security
from app.services.risk_scoring import RiskAssessment, calculate_risk

if TYPE_CHECKING:
    from app.services.chain_analysis import ICCChain
    from app.services.privilege_analysis import PrivilegeCandidate

@dataclass
class AnalysisResult:
    """
    Top-level structured result of Block 1-3 APK analysis.
    """
    status:      str = "ok"
    error:       Optional[str] = None

    manifest:    Optional[ManifestResult]    = None
    permissions: Optional[PermissionsResult] = None
    components:  Optional[ComponentsResult]  = None
    icc_surface: Optional[ICCResult]         = None
    
    # Block 3 additions and renaming
    manifest_icc: Optional[ICCResult]        = None
    code_icc:    Optional[ICCCodeAnalysisResult] = None
    chains:      Optional[List[ICCChain]] = None
    privilege_candidates: Optional[List[PrivilegeCandidate]] = None
    
    sdk_findings: Optional[SDKResult] = None
    privacy_findings: Optional[PrivacyResult] = None
    security_findings: Optional[SecurityResult] = None
    risk_assessment: Optional[RiskAssessment] = None


def analyse_apk(extracted_dir: Path) -> AnalysisResult:
    """
    Run the full Block 1-3 analysis pipeline on an extracted APK directory.
    """
    if not isinstance(extracted_dir, Path):
        extracted_dir = Path(extracted_dir)

    if not extracted_dir.exists() or not extracted_dir.is_dir():
        return AnalysisResult(
            status="invalid_input",
            error=f"Extracted directory does not exist or is not a directory: {extracted_dir}",
        )

    # ── Manifest ──────────────────────────────────────────────────────────────
    manifest = analyse_manifest(extracted_dir)

    if manifest.status != "ok":
        perms = analyse_permissions(manifest)
        comps = analyse_components(manifest)
        icc   = analyse_icc_surface(manifest)
        return AnalysisResult(
            status      = "manifest_error",
            error       = manifest.error,
            manifest    = manifest,
            permissions = perms,
            components  = comps,
            icc_surface = icc,
            manifest_icc = icc,
        )

    # ── Downstream analysis ───────────────────────────────────────────────────
    perms = analyse_permissions(manifest)
    comps = analyse_components(manifest)
    icc   = analyse_icc_surface(manifest)
    
    # ── Block 2 & 3 Additions ─────────────────────────────────────────────────
    code_icc = analyze_code_for_icc(
        str(extracted_dir),
        source_package=manifest.package or "unknown",
    )
    sdk_result = analyze_sdks(str(extracted_dir))
    privacy_result = analyze_privacy(
        permissions=perms,
        sdk_result=sdk_result,
        code_analysis=code_icc,
    )
    security_result = analyze_security(
        components=comps,
        permissions=perms,
        manifest_icc=icc,
        code_icc=code_icc,
        privilege_candidates=None,
        sdk_result=sdk_result,
    )
    risk_assessment = calculate_risk(privacy_result=privacy_result, security_result=security_result)

    return AnalysisResult(
        manifest    = manifest,
        permissions = perms,
        components  = comps,
        icc_surface = icc,
        manifest_icc = icc,
        code_icc = code_icc,
        sdk_findings = sdk_result,
        privacy_findings = privacy_result,
        security_findings = security_result,
        risk_assessment = risk_assessment,
    )
