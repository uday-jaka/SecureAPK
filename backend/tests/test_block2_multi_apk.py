from app.services.multi_apk_analyzer import analyze_multiple_apks
from app.services.manifest import ComponentRecord, ComponentType, ExportedStatus
from app.services.icc_code_analysis import ICCCodeAnalysisResult, CodeLevelICCEvidence, TargetResolution
from tests.test_block2_icc_graph import create_mock_analysis


def test_multi_apk_analyzer():
    a1 = create_mock_analysis("app1", [], [
        ComponentRecord("comp1", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    a2 = create_mock_analysis("app2", ["android.permission.CAMERA"], [
        ComponentRecord("comp2", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])

    code_evidence = CodeLevelICCEvidence(
        evidence_id="1", source_class="cls", source_method="mtd", dex_file="f.dex",
        source_package="app1", source_component="comp1", operation="startActivity",
        target_resolution=TargetResolution.EXPLICIT_COMPONENT, target_package="app2", target_component="comp2"
    )
    code_analyses = {"app1": ICCCodeAnalysisResult(status="ok", evidence=[code_evidence])}

    result = analyze_multiple_apks([a1, a2], code_analyses)
    
    assert len(result.applications) == 2
    assert result.edges_count == 1
    assert len(result.chains) > 0
    assert len(result.findings) == 1
    assert len(result.errors) == 0


def test_multi_apk_analyzer_with_error_status():
    a1 = create_mock_analysis("app1", [], [
        ComponentRecord("comp1", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    a1.status = "manifest_error"
    a1.error = "Failed to parse"
    
    a2 = create_mock_analysis("app2", [], [])
    
    result = analyze_multiple_apks([a1, a2])
    
    assert len(result.errors) == 1
    assert "manifest_error" in result.errors[0]
