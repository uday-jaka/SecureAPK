from app.services.manifest import ComponentRecord, ComponentType, ExportedStatus, IntentFilter
from app.services.icc_graph import build_icc_graph
from app.services.chain_analysis import discover_chains
from app.services.privilege_analysis import analyze_privileges
from app.services.icc_code_analysis import ICCCodeAnalysisResult, CodeLevelICCEvidence, TargetResolution
from tests.test_block2_icc_graph import create_mock_analysis


def test_no_privilege_escalation():
    a1 = create_mock_analysis("app1", ["android.permission.INTERNET"], [
        ComponentRecord("comp1", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    a2 = create_mock_analysis("app2", ["android.permission.INTERNET"], [
        ComponentRecord("comp2", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])

    code_evidence = CodeLevelICCEvidence(
        evidence_id="1", source_class="cls", source_method="mtd", dex_file="f.dex",
        source_package="app1", source_component="comp1", operation="startActivity",
        target_resolution=TargetResolution.EXPLICIT_COMPONENT, target_package="app2", target_component="comp2"
    )
    code_analyses = {"app1": ICCCodeAnalysisResult(status="ok", evidence=[code_evidence])}

    graph = build_icc_graph([a1, a2], code_analyses)
    chains = discover_chains(graph)
    candidates = analyze_privileges(chains)
    
    assert len(candidates) == 0


def test_potential_escalation():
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

    graph = build_icc_graph([a1, a2], code_analyses)
    chains = discover_chains(graph)
    candidates = analyze_privileges(chains)
    
    assert len(candidates) == 1
    c = candidates[0]
    assert c.source_package == "app1"
    assert c.target_privileged_package == "app2"
    assert "android.permission.CAMERA" in c.relevant_requested_permissions
    assert "potential structural privilege-escalation candidate" in c.reasoning.lower()
    assert "target application requests elevated permissions, but manifest analysis cannot prove" in c.uncertainty_limitations


def test_escalation_blocked_by_permission():
    a1 = create_mock_analysis("app1", [], [
        ComponentRecord("comp1", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    a2 = create_mock_analysis("app2", ["android.permission.CAMERA"], [
        ComponentRecord("comp2", ComponentType.ACTIVITY, ExportedStatus.TRUE, permission="signature_perm")
    ])

    code_evidence = CodeLevelICCEvidence(
        evidence_id="1", source_class="cls", source_method="mtd", dex_file="f.dex",
        source_package="app1", source_component="comp1", operation="startActivity",
        target_resolution=TargetResolution.EXPLICIT_COMPONENT, target_package="app2", target_component="comp2"
    )
    code_analyses = {"app1": ICCCodeAnalysisResult(status="ok", evidence=[code_evidence])}

    graph = build_icc_graph([a1, a2], code_analyses)
    chains = discover_chains(graph)
    candidates = analyze_privileges(chains)
    
    assert len(candidates) == 0


def test_escalation_via_chain():
    a1 = create_mock_analysis("app1", [], [
        ComponentRecord("comp1", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    a2 = create_mock_analysis("app2", [], [
        ComponentRecord("comp2", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    a3 = create_mock_analysis("app3", ["android.permission.CAMERA"], [
        ComponentRecord("comp3", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])

    c1 = CodeLevelICCEvidence(
        evidence_id="1", source_class="cls", source_method="mtd", dex_file="f.dex",
        source_package="app1", source_component="comp1", operation="startActivity",
        target_resolution=TargetResolution.EXPLICIT_COMPONENT, target_package="app2", target_component="comp2"
    )
    c2 = CodeLevelICCEvidence(
        evidence_id="1", source_class="cls", source_method="mtd", dex_file="f.dex",
        source_package="app2", source_component="comp2", operation="startActivity",
        target_resolution=TargetResolution.EXPLICIT_COMPONENT, target_package="app3", target_component="comp3"
    )
    
    code_analyses = {
        "app1": ICCCodeAnalysisResult(status="ok", evidence=[c1]),
        "app2": ICCCodeAnalysisResult(status="ok", evidence=[c2])
    }

    graph = build_icc_graph([a1, a2, a3], code_analyses)
    chains = discover_chains(graph)
    candidates = analyze_privileges(chains)
    
    found = False
    for c in candidates:
        if c.source_package == "app1" and c.target_privileged_package == "app3" and c.chain_order == 2:
            found = True
    assert found


def test_privilege_unknown_exported_status():
    a1 = create_mock_analysis("app1", [], [
        ComponentRecord("comp1", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    a2 = create_mock_analysis("app2", ["android.permission.CAMERA"], [
        ComponentRecord("comp2", ComponentType.ACTIVITY, ExportedStatus.UNKNOWN)
    ])

    code_evidence = CodeLevelICCEvidence(
        evidence_id="1", source_class="cls", source_method="mtd", dex_file="f.dex",
        source_package="app1", source_component="comp1", operation="startActivity",
        target_resolution=TargetResolution.EXPLICIT_COMPONENT, target_package="app2", target_component="comp2"
    )
    code_analyses = {"app1": ICCCodeAnalysisResult(status="ok", evidence=[code_evidence])}

    graph = build_icc_graph([a1, a2], code_analyses)
    chains = discover_chains(graph)
    candidates = analyze_privileges(chains)
    
    assert len(candidates) == 1
    assert "Exported status could not be established from the manifest." in candidates[0].uncertainty_limitations
