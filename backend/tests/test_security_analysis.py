import pytest
from app.services.security_analysis import analyze_security
from app.services.components import ComponentsResult
from app.services.manifest import ComponentRecord, ComponentType, ExportedStatus
from app.services.icc import ICCResult, ICCEntryPoint
from app.services.icc_code_analysis import ICCCodeAnalysisResult, CodeLevelICCEvidence, TargetResolution

def test_exported_true_signal():
    comp = ComponentRecord(
        name=".A",
        component_type=ComponentType.ACTIVITY,
        exported=ExportedStatus.TRUE,
        permission=None,
        intent_filters=[]
    )
    components = ComponentsResult(status="ok", activities=[comp])
    result = analyze_security(components=components)
    
    assert len(result.signals) == 1
    assert result.signals[0].category == "exported components"
    assert "without permission" in result.signals[0].signal

def test_exported_false_barrier():
    comp = ComponentRecord(
        name=".A",
        component_type=ComponentType.ACTIVITY,
        exported=ExportedStatus.FALSE,
        permission=None,
        intent_filters=[]
    )
    components = ComponentsResult(status="ok", activities=[comp])
    result = analyze_security(components=components)
    assert len(result.signals) == 0

def test_exported_unknown_uncertainty():
    comp = ComponentRecord(
        name=".A",
        component_type=ComponentType.ACTIVITY,
        exported=ExportedStatus.UNKNOWN,
        permission=None,
        intent_filters=[]
    )
    components = ComponentsResult(status="ok", activities=[comp])
    result = analyze_security(components=components)
    assert len(result.signals) == 1
    assert result.signals[0].category == "exported=UNKNOWN"

def test_unresolved_icc_evidence():
    ev = CodeLevelICCEvidence(
        evidence_id="1",
        source_package="pkg",
        source_class="cls",
        source_method="mtd",
        operation="startActivity",
        target_resolution=TargetResolution.UNRESOLVED,
        dex_file="classes.dex"
    )
    code_icc = ICCCodeAnalysisResult(status="ok", evidence=[ev])
    result = analyze_security(code_icc=code_icc)
    assert len(result.signals) == 1
    assert result.signals[0].category == "unresolved ICC destinations"
