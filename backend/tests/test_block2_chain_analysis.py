from app.services.manifest import ComponentRecord, ComponentType, ExportedStatus, IntentFilter
from app.services.icc_graph import build_icc_graph
from app.services.chain_analysis import discover_chains
from app.services.icc_code_analysis import ICCCodeAnalysisResult, CodeLevelICCEvidence, TargetResolution
from tests.test_block2_icc_graph import create_mock_analysis


def test_first_order_chain():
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
    code_analyses = {"app1": ICCCodeAnalysisResult(status="ok", evidence=[code_evidence])}

    graph = build_icc_graph([a1, a2], code_analyses)
    chains = discover_chains(graph, max_order=4)

    assert len(chains) == 1
    assert chains[0].order == 1
    assert chains[0].packages == ["app1", "app2"]


def test_second_order_chain():
    # app1 -> app2 -> app3
    a1 = create_mock_analysis("app1", [], [
        ComponentRecord("comp1", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    a2 = create_mock_analysis("app2", [], [
        ComponentRecord("comp2", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    a3 = create_mock_analysis("app3", [], [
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
    chains = discover_chains(graph, max_order=4)
    
    found = False
    for chain in chains:
        if chain.order == 2 and chain.packages == ["app1", "app2", "app3"]:
            found = True
            break
            
    assert found


def test_max_order_enforced():
    # app1 -> app2 -> app3 -> app4 -> app5
    analyses = []
    code_analyses = {}
    for i in range(1, 6):
        analyses.append(create_mock_analysis(f"app{i}", [], [
            ComponentRecord(f"comp{i}", ComponentType.ACTIVITY, ExportedStatus.TRUE)
        ]))
        
        if i < 5:
            code_analyses[f"app{i}"] = ICCCodeAnalysisResult(status="ok", evidence=[
                CodeLevelICCEvidence(
                    evidence_id="1", source_class="cls", source_method="mtd", dex_file="f.dex",
        source_package=f"app{i}", source_component=f"comp{i}", operation="startActivity",
                    target_resolution=TargetResolution.EXPLICIT_COMPONENT, target_package=f"app{i+1}", target_component=f"comp{i+1}"
                )
            ])

    graph = build_icc_graph(analyses, code_analyses)
    
    chains = discover_chains(graph, max_order=2)
    for chain in chains:
        assert chain.order <= 2
        assert len(chain.nodes) <= 3


def test_cycle_handling():
    # app1 <-> app2
    a1 = create_mock_analysis("app1", [], [
        ComponentRecord("comp1", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])
    a2 = create_mock_analysis("app2", [], [
        ComponentRecord("comp2", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    ])

    c1 = CodeLevelICCEvidence(
        evidence_id="1", source_class="cls", source_method="mtd", dex_file="f.dex",
        source_package="app1", source_component="comp1", operation="startActivity",
        target_resolution=TargetResolution.EXPLICIT_COMPONENT, target_package="app2", target_component="comp2"
    )
    c2 = CodeLevelICCEvidence(
        evidence_id="1", source_class="cls", source_method="mtd", dex_file="f.dex",
        source_package="app2", source_component="comp2", operation="startActivity",
        target_resolution=TargetResolution.EXPLICIT_COMPONENT, target_package="app1", target_component="comp1"
    )

    code_analyses = {
        "app1": ICCCodeAnalysisResult(status="ok", evidence=[c1]),
        "app2": ICCCodeAnalysisResult(status="ok", evidence=[c2])
    }

    graph = build_icc_graph([a1, a2], code_analyses)
    chains = discover_chains(graph, max_order=4)

    for chain in chains:
        assert len(set(n.id for n in chain.nodes)) == len(chain.nodes)
