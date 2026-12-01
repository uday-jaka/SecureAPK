from app.services.analyzer import AnalysisResult
from app.services.components import ComponentsResult
from app.services.manifest import ComponentRecord, ComponentType, ExportedStatus, IntentFilter, ManifestResult
from app.services.permissions import PermissionsResult, PermissionRecord
from app.services.icc_graph import build_icc_graph
from app.services.icc_code_analysis import ICCCodeAnalysisResult, CodeLevelICCEvidence, TargetResolution

def create_mock_analysis(package_name: str, perms: list[str], components: list[ComponentRecord]) -> AnalysisResult:
    manifest = ManifestResult(package=package_name, permissions=perms)
    perms_result = PermissionsResult(permissions=[PermissionRecord(name=p) for p in perms])
    
    comps = ComponentsResult()
    for c in components:
        if c.component_type == ComponentType.ACTIVITY:
            comps.activities.append(c)
        elif c.component_type == ComponentType.SERVICE:
            comps.services.append(c)
            
    return AnalysisResult(
        status="ok",
        manifest=manifest,
        permissions=perms_result,
        components=comps,
        icc_surface=None
    )


def test_build_icc_graph_no_edges():
    a1 = create_mock_analysis("app1", [], [
        ComponentRecord("comp1", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    a2 = create_mock_analysis("app2", [], [
        ComponentRecord("comp2", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    
    graph = build_icc_graph([a1, a2])
    assert len(graph.nodes) == 2
    assert len(graph.edges) == 0


def test_manifest_compatibility_no_edge():
    # Only manifest compatibility, no code evidence -> no edge
    a1 = create_mock_analysis("app1", [], [
        ComponentRecord("sender", ComponentType.ACTIVITY, ExportedStatus.TRUE, intent_filters=[
            IntentFilter(actions=["ACTION_TEST"])
        ])
    ])
    a2 = create_mock_analysis("app2", [], [
        ComponentRecord("receiver", ComponentType.ACTIVITY, ExportedStatus.TRUE, intent_filters=[
            IntentFilter(actions=["ACTION_TEST"])
        ])
    ])
    
    graph = build_icc_graph([a1, a2])
    assert len(graph.nodes) == 2
    assert len(graph.edges) == 0 
    assert len(graph.manifest_compatibilities) == 2


def test_explicit_code_evidence_creates_edge():
    a1 = create_mock_analysis("app1", [], [
        ComponentRecord("comp1", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    a2 = create_mock_analysis("app2", [], [
        ComponentRecord("comp2", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    
    code_evidence = CodeLevelICCEvidence(
        evidence_id="1", source_class="cls", source_method="mtd", dex_file="f.dex",
        source_package="app1",
        source_component="comp1",
        operation="startActivity",
        target_resolution=TargetResolution.EXPLICIT_COMPONENT,
        target_package="app2",
        target_component="comp2"
    )
    
    code_analyses = {
        "app1": ICCCodeAnalysisResult(status="ok", evidence=[code_evidence])
    }
    
    graph = build_icc_graph([a1, a2], code_analyses)
    assert len(graph.edges) == 1
    assert graph.edges[0].source_node.package == "app1"
    assert graph.edges[0].target_node.package == "app2"


def test_implicit_code_evidence_creates_edge():
    a1 = create_mock_analysis("app1", [], [
        ComponentRecord("comp1", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    a2 = create_mock_analysis("app2", [], [
        ComponentRecord("receiver", ComponentType.ACTIVITY, ExportedStatus.TRUE, intent_filters=[
            IntentFilter(actions=["ACTION_TEST"])
        ])
    ])
    
    code_evidence = CodeLevelICCEvidence(
        evidence_id="2", source_class="cls", source_method="mtd", dex_file="f.dex",
        source_package="app1",
        source_component="comp1",
        operation="startActivity",
        target_resolution=TargetResolution.IMPLICIT,
        intent_action="ACTION_TEST"
    )
    
    code_analyses = {
        "app1": ICCCodeAnalysisResult(status="ok", evidence=[code_evidence])
    }
    
    graph = build_icc_graph([a1, a2], code_analyses)
    assert len(graph.edges) == 1
    assert graph.edges[0].target_node.component_name == "receiver"


def test_unresolved_evidence():
    a1 = create_mock_analysis("app1", [], [
        ComponentRecord("comp1", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    
    code_evidence = CodeLevelICCEvidence(
        evidence_id="3", source_class="cls", source_method="mtd", dex_file="f.dex",
        source_package="app1",
        source_component="comp1",
        operation="startActivity",
        target_resolution=TargetResolution.UNRESOLVED
    )
    
    code_analyses = {
        "app1": ICCCodeAnalysisResult(status="ok", evidence=[code_evidence])
    }
    
    graph = build_icc_graph([a1], code_analyses)
    assert len(graph.edges) == 0
    assert len(graph.unresolved_outbound_evidence) == 1


def test_build_icc_graph_exported_false():
    a1 = create_mock_analysis("app1", [], [
        ComponentRecord("comp1", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    a2 = create_mock_analysis("app2", [], [
        ComponentRecord("comp2", ComponentType.ACTIVITY, ExportedStatus.FALSE)
    ])
    
    code_evidence = CodeLevelICCEvidence(
        evidence_id="4", source_class="cls", source_method="mtd", dex_file="f.dex",
        source_package="app1",
        source_component="comp1",
        operation="startActivity",
        target_resolution=TargetResolution.EXPLICIT_COMPONENT,
        target_package="app2",
        target_component="comp2"
    )
    
    code_analyses = {
        "app1": ICCCodeAnalysisResult(status="ok", evidence=[code_evidence])
    }
    
    graph = build_icc_graph([a1, a2], code_analyses)
    # Edge blocked because exported=false
    assert len(graph.edges) == 0
    assert len(graph.unresolved_outbound_evidence) == 0 # we just ignore it


def test_build_icc_graph_exported_unknown():
    a1 = create_mock_analysis("app1", [], [
        ComponentRecord("comp1", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    a2 = create_mock_analysis("app2", [], [
        ComponentRecord("comp2", ComponentType.ACTIVITY, ExportedStatus.UNKNOWN)
    ])
    
    code_evidence = CodeLevelICCEvidence(
        evidence_id="5", source_class="cls", source_method="mtd", dex_file="f.dex",
        source_package="app1",
        source_component="comp1",
        operation="startActivity",
        target_resolution=TargetResolution.EXPLICIT_COMPONENT,
        target_package="app2",
        target_component="comp2"
    )
    
    code_analyses = {
        "app1": ICCCodeAnalysisResult(status="ok", evidence=[code_evidence])
    }
    
    graph = build_icc_graph([a1, a2], code_analyses)
    # Edge allowed because UNKNOWN
    assert len(graph.edges) == 1
