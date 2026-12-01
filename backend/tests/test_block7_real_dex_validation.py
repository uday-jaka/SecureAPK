import pytest
from pathlib import Path
from app.services.extraction import validate_and_extract
from app.services.analyzer import analyse_apk
from app.services.icc_code_analysis import analyze_code_for_icc, CodeLevelICCEvidence, TargetResolution, Confidence, ICCCodeAnalysisResult
from app.services.multi_apk_analyzer import analyze_multiple_apks
from tests.test_block2_icc_graph import create_mock_analysis
from app.services.manifest import ComponentRecord, ComponentType, ExportedStatus


def test_real_digital_calculator_compatibility():
    """
    Phase 8: REAL APK COMPATIBILITY
    Run the real Digital Calculator APK through the same production pipeline.
    Expected privilege candidates may remain: 0.
    """
    apk_path = Path("backend/data/uploads/bb415a3c5b48476e99508c9b14e9b756.apk")
    if not apk_path.exists():
        pytest.skip(f"Test fixture not found: {apk_path}")

    # 1. Safe extraction
    res = validate_and_extract(apk_path)
    assert res.status == "ok", f"Extraction failed: {res.error}"
    assert res.extraction_dir is not None

    # 2. Manifest parsing (analyse_apk)
    apk_analysis = analyse_apk(res.extraction_dir)
    assert apk_analysis.status == "ok"
    assert apk_analysis.manifest is not None
    
    pkg = apk_analysis.manifest.package
    assert pkg == "com.adeeteya.digital_calculator"
    assert len(apk_analysis.manifest.activities) > 0

    # 3. Real DEX ICC parsing (production parser)
    code_icc = analyze_code_for_icc(str(res.extraction_dir), pkg)
    assert code_icc.status == "ok"
    # Even if it finds internal ICC, it shouldn't find privilege escalation candidates.

    # 4. Production Multi-APK Graph & Chain analysis
    multi = analyze_multiple_apks([apk_analysis], {pkg: code_icc})
    
    # Assert cross-application identity
    assert pkg in multi.applications
    
    # 5. Expected candidates must be 0 for the compatibility test
    assert len(multi.findings) == 0


def test_fallback_level3_mocked_fixtures():
    """
    Since no compiler toolchain is available to generate deterministic DEX/APK files,
    we test the production boundaries using LEVEL 3 Mocked IR (as directed in fallback instructions).
    """
    a1 = create_mock_analysis("app.a", [], [
        ComponentRecord("ActA", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    a2 = create_mock_analysis("app.b", [], [
        ComponentRecord("ActB", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    a3 = create_mock_analysis("app.c", ["android.permission.READ_SMS"], [
        ComponentRecord("ActC", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    
    code_evidence_1 = CodeLevelICCEvidence(
        evidence_id="1", source_class="ActA", source_method="mtd", dex_file="f.dex",
        source_package="app.a", source_component="ActA", operation="startActivity",
        target_resolution=TargetResolution.EXPLICIT_COMPONENT, target_package="app.b", target_component="ActB"
    )
    code_evidence_2 = CodeLevelICCEvidence(
        evidence_id="2", source_class="ActB", source_method="mtd", dex_file="f.dex",
        source_package="app.b", source_component="ActB", operation="startActivity",
        target_resolution=TargetResolution.EXPLICIT_COMPONENT, target_package="app.c", target_component="ActC"
    )
    
    code_analyses = {
        "app.a": ICCCodeAnalysisResult(status="ok", evidence=[code_evidence_1]),
        "app.b": ICCCodeAnalysisResult(status="ok", evidence=[code_evidence_2]),
        "app.c": ICCCodeAnalysisResult(status="ok", evidence=[])
    }
    
    multi = analyze_multiple_apks([a1, a2, a3], code_analyses)
    
    # Check application identities
    assert "app.a" in multi.applications
    assert "app.b" in multi.applications
    assert "app.c" in multi.applications
    
    # Check edge directions and count
    assert multi.edges_count == 2
    
    # Check chain order
    assert len(multi.chains) == 3
    orders = [c.order for c in multi.chains]
    assert 1 in orders
    assert 2 in orders
    
    # Check candidates
    assert len(multi.findings) == 2
