import json
import os
from dataclasses import asdict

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

def run_scenario(scenario_id, desc, apps_data, code_evidences, expected):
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
    
    observed_edges = len(graph.edges)
    observed_chain_orders = sorted(list(set([c.order for c in chains])))
    observed_candidates = len(candidates)
    unresolved_count = len(graph.unresolved_outbound_evidence)
    
    pass_fail = "PASS"
    if observed_edges != expected['edges']: pass_fail = "FAIL"
    if expected.get('chain_orders') and not all(o in observed_chain_orders for o in expected['chain_orders']): pass_fail = "FAIL"
    if observed_candidates != expected['candidates']: pass_fail = "FAIL"
    
    return {
        "scenario_id": scenario_id,
        "description": desc,
        "fixture_type": "Synthetic IR",
        "validation_level": "LEVEL 3",
        "application_count": len(apps_data),
        "expected": expected,
        "observed": {
            "edges": observed_edges,
            "chain_orders": observed_chain_orders,
            "candidates": observed_candidates,
            "unresolved_count": unresolved_count
        },
        "pass_fail": pass_fail,
        "candidates_detail": [asdict(c) for c in candidates]
    }

def main():
    scenarios = []
    
    # R1
    scenarios.append(run_scenario(
        "R1", "Simple ICC Edge",
        [
            {"pkg": "com.app.a", "comps": [{"name": "ActA"}], "perms": []},
            {"pkg": "com.app.b", "comps": [{"name": "ActB"}], "perms": ["android.permission.READ_SMS"]}
        ],
        [
            CodeLevelICCEvidence(
                evidence_id="1", source_package="com.app.a", source_class="ActA", source_method="onCreate",
                operation="startActivity", target_resolution=TargetResolution.EXPLICIT_COMPONENT,
                dex_file="classes.dex", source_component="ActA", target_package="com.app.b", target_component="ActB"
            )
        ],
        {"edges": 1, "candidates": 1, "chain_orders": [1]}
    ))
    
    # R2
    scenarios.append(run_scenario(
        "R2", "Second-order chain",
        [
            {"pkg": "com.app.a", "comps": [{"name": "ActA"}], "perms": []},
            {"pkg": "com.app.b", "comps": [{"name": "ActB"}], "perms": []},
            {"pkg": "com.app.c", "comps": [{"name": "ActC"}], "perms": ["android.permission.READ_SMS"]}
        ],
        [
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
        ],
        {"edges": 2, "candidates": 2, "chain_orders": [1, 2]}
    ))
    
    # R3
    scenarios.append(run_scenario(
        "R3", "Third-order chain",
        [
            {"pkg": "com.app.a", "comps": [{"name": "ActA"}], "perms": []},
            {"pkg": "com.app.b", "comps": [{"name": "ActB"}], "perms": []},
            {"pkg": "com.app.c", "comps": [{"name": "ActC"}], "perms": []},
            {"pkg": "com.app.d", "comps": [{"name": "ActD"}], "perms": ["android.permission.READ_SMS"]}
        ],
        [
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
        ],
        {"edges": 3, "candidates": 3, "chain_orders": [1, 2, 3]}
    ))
    
    # R4
    scenarios.append(run_scenario(
        "R4", "Unresolved Target",
        [
            {"pkg": "com.app.a", "comps": [{"name": "ActA"}]},
            {"pkg": "com.app.b", "comps": [{"name": "ActB"}], "perms": ["android.permission.READ_SMS"]}
        ],
        [
            CodeLevelICCEvidence(
                evidence_id="1", source_package="com.app.a", source_class="ActA", source_method="onCreate",
                operation="startActivity", target_resolution=TargetResolution.UNRESOLVED,
                dex_file="classes.dex", source_component="ActA"
            )
        ],
        {"edges": 0, "candidates": 0, "chain_orders": []}
    ))
    
    # R5
    scenarios.append(run_scenario(
        "R5", "Negative baseline",
        [
            {"pkg": "com.app.a", "comps": [{"name": "ActA"}]},
            {"pkg": "com.app.b", "comps": [{"name": "ActB"}]}
        ],
        [],
        {"edges": 0, "candidates": 0, "chain_orders": []}
    ))
    
    # R6
    scenarios.append(run_scenario(
        "R6", "Manifest-only compatibility negative",
        [
            {"pkg": "com.app.a", "comps": [{"name": "ActA", "filters": [IntentFilter(actions=["TEST_ACTION"])]}], "perms": []},
            {"pkg": "com.app.b", "comps": [{"name": "ActB", "filters": [IntentFilter(actions=["TEST_ACTION"])]}], "perms": ["android.permission.READ_SMS"]}
        ],
        [],
        {"edges": 0, "candidates": 0, "chain_orders": []}
    ))
    
    # R7
    scenarios.append(run_scenario(
        "R7", "Permission-only negative",
        [
            {"pkg": "com.app.a", "comps": [{"name": "ActA"}], "perms": []},
            {"pkg": "com.app.b", "comps": [{"name": "ActB"}], "perms": ["android.permission.READ_SMS"]}
        ],
        [],
        {"edges": 0, "candidates": 0, "chain_orders": []}
    ))
    
    # R8
    scenarios.append(run_scenario(
        "R8", "Permission-barrier negative",
        [
            {"pkg": "com.app.a", "comps": [{"name": "ActA"}], "perms": []},
            {"pkg": "com.app.b", "comps": [{"name": "ActB", "permission": "com.custom.PERM"}], "perms": ["android.permission.READ_SMS"]}
        ],
        [
            CodeLevelICCEvidence(
                evidence_id="1", source_package="com.app.a", source_class="ActA", source_method="onCreate",
                operation="startActivity", target_resolution=TargetResolution.EXPLICIT_COMPONENT,
                dex_file="classes.dex", source_component="ActA", target_package="com.app.b", target_component="ActB"
            )
        ],
        {"edges": 1, "candidates": 0, "chain_orders": [1]}
    ))
    
    # R9
    scenarios.append(run_scenario(
        "R9", "Cross-application boundary",
        [
            {"pkg": "com.app.a", "comps": [{"name": "ActA"}], "perms": []},
            {"pkg": "com.app.b", "comps": [{"name": "ActB"}], "perms": ["android.permission.READ_SMS"]}
        ],
        [
            CodeLevelICCEvidence(
                evidence_id="1", source_package="com.app.a", source_class="ActA", source_method="onCreate",
                operation="startActivity", target_resolution=TargetResolution.EXPLICIT_COMPONENT,
                dex_file="classes.dex", source_component="ActA", target_package="com.app.b", target_component="ActB"
            )
        ],
        {"edges": 1, "candidates": 1, "chain_orders": [1]}
    ))
    
    matrix = []
    results = []
    
    for s in scenarios:
        matrix.append({
            "scenario_id": s["scenario_id"],
            "description": s["description"],
            "fixture_type": s["fixture_type"],
            "application_count": s["application_count"],
            "expected_icc_edges": s["expected"]["edges"],
            "expected_chain_orders": s["expected"]["chain_orders"],
            "expected_candidate_count": s["expected"]["candidates"],
            "expected_uncertainty": "Yes",
            "validation_level": s["validation_level"],
            "notes": ""
        })
        
        results.append({
            "scenario_id": s["scenario_id"],
            "expected": s["expected"],
            "observed": s["observed"],
            "pass_fail": s["pass_fail"],
            "validation_level": s["validation_level"],
            "uncertainty_behavior": "Preserved" if s["observed"]["unresolved_count"] > 0 or s["observed"]["candidates"] > 0 else "N/A"
        })
        
    os.makedirs("backend/data/research", exist_ok=True)
    
    with open("backend/data/research/real_dex_validation_matrix.json", "w") as f:
        json.dump(matrix, f, indent=2)
        
    with open("backend/data/research/real_dex_validation_results.json", "w") as f:
        json.dump(results, f, indent=2)
        
    with open("backend/data/research/real_dex_validation_summary.md", "w") as f:
        f.write("# Real DEX Privilege-Escalation Validation Summary\n\n")
        
        f.write("## Phase 11 - FINAL REPORT\n\n")
        f.write("1. Toolchain available: None (Missing java, javac, d8, smali/baksmali, SDK build tools)\n")
        f.write("2. Fixture-generation method: Mocked IR fallback due to toolchain limitations. Real APK fixture used for compatibility testing only.\n")
        f.write("3. Number of real APK fixtures: 1 (Digital Calculator)\n")
        f.write("4. Number of real DEX fixtures: 0\n")
        f.write("5. Number of mocked fixtures retained: 9\n\n")

        f.write("## LEVEL 3 — Mocked IR\n\n")
        f.write("The following scenarios were validated using mocked intermediate representation (LEVEL 3) as deterministic LEVEL 1/2 fixture generation was impractical on the local machine.\n\n")
        
        f.write("| Scenario | Level | Expected | Observed | Pass/Fail |\n")
        f.write("|----------|-------|----------|----------|-----------|\n")
        for r in results:
            f.write(f"| {r['scenario_id']} | {r['validation_level']} | {r['expected']['candidates']} | {r['observed']['candidates']} | {r['pass_fail']} |\n")
        f.write("\n\n## Limitations\n")
        f.write("Due to the lack of a Java compiler, Android SDK, and smali/baksmali in the environment, it was impossible to deterministically compile the cross-application ICC fixtures into real DEX or APK files without violating the constraint against installing large unrelated toolchains. Therefore, the structural validity of the pipeline for these multi-apk boundaries falls back to the mocked intermediate representation (LEVEL 3) as designed.\n")

if __name__ == '__main__':
    main()
