import pytest
from app.services.analyzer import AnalysisResult
from app.services.manifest import ManifestResult, ComponentRecord, ComponentType, ExportedStatus, IntentFilter
from app.services.permissions import PermissionsResult, PermissionRecord
from app.services.components import ComponentsResult
from app.services.icc_code_analysis import ICCCodeAnalysisResult, CodeLevelICCEvidence, TargetResolution
from app.services.icc_graph import build_icc_graph
from app.services.chain_analysis import discover_chains
from app.services.privilege_analysis import analyze_privileges

def create_app(pkg, perms, comps):
    manifest = ManifestResult(status="ok", package=pkg)
    permissions = PermissionsResult(status="ok", permissions=[PermissionRecord(name=p) for p in perms])
    comp_records = []
    for c in comps:
        comp_records.append(ComponentRecord(
            name=c['name'],
            component_type=c.get('type', ComponentType.ACTIVITY),
            exported=c.get('exported', ExportedStatus.TRUE),
            permission=c.get('permission'),
            intent_filters=c.get('filters', [])
        ))
    components = ComponentsResult(status="ok", activities=comp_records)
    return AnalysisResult(status="ok", manifest=manifest, permissions=permissions, components=components)

def helper_test_scenario(apps_data, code_evidences, expected):
    apps = [create_app(a['pkg'], a.get('perms', []), a['comps']) for a in apps_data]
    
    code_analyses = {}
    for ev in code_evidences:
        pkg = ev.source_package
        if pkg not in code_analyses:
            code_analyses[pkg] = ICCCodeAnalysisResult(status="ok", evidence=[])
        code_analyses[pkg].evidence.append(ev)
        
    graph = build_icc_graph(apps, code_analyses)
    chains = discover_chains(graph)
    candidates = analyze_privileges(chains)
    
    assert len(graph.edges) == expected['edges']
    if expected.get('chain_orders'):
        observed_chain_orders = sorted(list(set([c.order for c in chains])))
        for order in expected['chain_orders']:
            assert order in observed_chain_orders
    assert len(candidates) == expected['candidates']
    return graph, chains, candidates

def test_s1_negative_baseline():
    apps_data = [
        {"pkg": "com.app.a", "comps": [{"name": "ActA"}]},
        {"pkg": "com.app.b", "comps": [{"name": "ActB"}]}
    ]
    helper_test_scenario(apps_data, [], {"edges": 0, "candidates": 0, "chain_orders": []})

def test_s2_simple_chain():
    apps_data = [
        {"pkg": "com.app.a", "comps": [{"name": "ActA"}], "perms": []},
        {"pkg": "com.app.b", "comps": [{"name": "ActB"}], "perms": ["android.permission.READ_SMS"]}
    ]
    ev = [CodeLevelICCEvidence(
        evidence_id="1", source_package="com.app.a", source_class="ActA", source_method="onCreate",
        operation="startActivity", target_resolution=TargetResolution.EXPLICIT_COMPONENT,
        dex_file="classes.dex", source_component="ActA", target_package="com.app.b", target_component="ActB"
    )]
    graph, chains, candidates = helper_test_scenario(apps_data, ev, {"edges": 1, "candidates": 1, "chain_orders": [1]})
    assert graph.edges[0].source_node.id == "com.app.a/ActA"
    assert graph.edges[0].target_node.id == "com.app.b/ActB"

def test_s3_second_order_chain():
    apps_data = [
        {"pkg": "com.app.a", "comps": [{"name": "ActA"}], "perms": []},
        {"pkg": "com.app.b", "comps": [{"name": "ActB"}], "perms": []},
        {"pkg": "com.app.c", "comps": [{"name": "ActC"}], "perms": ["android.permission.READ_SMS"]}
    ]
    ev = [
        CodeLevelICCEvidence(
            evidence_id="1", source_package="com.app.a", source_class="ActA", source_method="onCreate",
            operation="startActivity", target_resolution=TargetResolution.EXPLICIT_COMPONENT,
            dex_file="classes.dex", source_component="ActA", target_package="com.app.b", target_component="ActB"
        ),
        CodeLevelICCEvidence(
            evidence_id="2", source_package="com.app.b", source_class="ActB", source_method="onCreate",
            operation="startActivity", target_resolution=TargetResolution.EXPLICIT_COMPONENT,
            dex_file="classes.dex", source_component="ActB", target_package="com.app.c", target_component="ActC"
        )
    ]
    helper_test_scenario(apps_data, ev, {"edges": 2, "candidates": 2, "chain_orders": [1, 2]})

def test_s4_third_order_chain():
    apps_data = [
        {"pkg": "com.app.a", "comps": [{"name": "ActA"}], "perms": []},
        {"pkg": "com.app.b", "comps": [{"name": "ActB"}], "perms": []},
        {"pkg": "com.app.c", "comps": [{"name": "ActC"}], "perms": []},
        {"pkg": "com.app.d", "comps": [{"name": "ActD"}], "perms": ["android.permission.READ_SMS"]}
    ]
    ev = [
        CodeLevelICCEvidence(
            evidence_id="1", source_package="com.app.a", source_class="ActA", source_method="onCreate",
            operation="startActivity", target_resolution=TargetResolution.EXPLICIT_COMPONENT,
            dex_file="classes.dex", source_component="ActA", target_package="com.app.b", target_component="ActB"
        ),
        CodeLevelICCEvidence(
            evidence_id="2", source_package="com.app.b", source_class="ActB", source_method="onCreate",
            operation="startActivity", target_resolution=TargetResolution.EXPLICIT_COMPONENT,
            dex_file="classes.dex", source_component="ActB", target_package="com.app.c", target_component="ActC"
        ),
        CodeLevelICCEvidence(
            evidence_id="3", source_package="com.app.c", source_class="ActC", source_method="onCreate",
            operation="startActivity", target_resolution=TargetResolution.EXPLICIT_COMPONENT,
            dex_file="classes.dex", source_component="ActC", target_package="com.app.d", target_component="ActD"
        )
    ]
    helper_test_scenario(apps_data, ev, {"edges": 3, "candidates": 3, "chain_orders": [1, 2, 3]})

def test_s5_unresolved_icc_target():
    apps_data = [
        {"pkg": "com.app.a", "comps": [{"name": "ActA"}]},
        {"pkg": "com.app.b", "comps": [{"name": "ActB"}], "perms": ["android.permission.READ_SMS"]}
    ]
    ev = [CodeLevelICCEvidence(
        evidence_id="1", source_package="com.app.a", source_class="ActA", source_method="onCreate",
        operation="startActivity", target_resolution=TargetResolution.UNRESOLVED,
        dex_file="classes.dex", source_component="ActA"
    )]
    graph, chains, candidates = helper_test_scenario(apps_data, ev, {"edges": 0, "candidates": 0, "chain_orders": []})
    assert len(graph.unresolved_outbound_evidence) == 1

def test_s6_manifest_only_compatibility_negative():
    apps_data = [
        {"pkg": "com.app.a", "comps": [{"name": "ActA", "filters": [IntentFilter(actions=["TEST_ACTION"])]}], "perms": []},
        {"pkg": "com.app.b", "comps": [{"name": "ActB", "filters": [IntentFilter(actions=["TEST_ACTION"])]}], "perms": ["android.permission.READ_SMS"]}
    ]
    # manifest compatibility might be reported, but NO directed ICC edge
    graph, chains, candidates = helper_test_scenario(apps_data, [], {"edges": 0, "candidates": 0, "chain_orders": []})
    assert len(graph.edges) == 0

def test_s7_permission_only_negative():
    apps_data = [
        {"pkg": "com.app.a", "comps": [{"name": "ActA"}], "perms": []},
        {"pkg": "com.app.b", "comps": [{"name": "ActB"}], "perms": ["android.permission.READ_SMS"]}
    ]
    helper_test_scenario(apps_data, [], {"edges": 0, "candidates": 0, "chain_orders": []})

def test_s8_permission_barrier_negative():
    apps_data = [
        {"pkg": "com.app.a", "comps": [{"name": "ActA"}], "perms": []},
        {"pkg": "com.app.b", "comps": [{"name": "ActB", "permission": "com.custom.PERM"}], "perms": ["android.permission.READ_SMS"]}
    ]
    ev = [CodeLevelICCEvidence(
        evidence_id="1", source_package="com.app.a", source_class="ActA", source_method="onCreate",
        operation="startActivity", target_resolution=TargetResolution.EXPLICIT_COMPONENT,
        dex_file="classes.dex", source_component="ActA", target_package="com.app.b", target_component="ActB"
    )]
    helper_test_scenario(apps_data, ev, {"edges": 1, "candidates": 0, "chain_orders": [1]})

def test_s9_cross_application_boundary():
    apps_data = [
        {"pkg": "com.app.a", "comps": [{"name": "ActA"}], "perms": []},
        {"pkg": "com.app.b", "comps": [{"name": "ActB"}], "perms": ["android.permission.READ_SMS"]}
    ]
    ev = [CodeLevelICCEvidence(
        evidence_id="1", source_package="com.app.a", source_class="ActA", source_method="onCreate",
        operation="startActivity", target_resolution=TargetResolution.EXPLICIT_COMPONENT,
        dex_file="classes.dex", source_component="ActA", target_package="com.app.b", target_component="ActB"
    )]
    graph, chains, candidates = helper_test_scenario(apps_data, ev, {"edges": 1, "candidates": 1, "chain_orders": [1]})
    assert graph.edges[0].source_node.package != graph.edges[0].target_node.package
