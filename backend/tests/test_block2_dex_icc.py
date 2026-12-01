import pytest
from unittest.mock import MagicMock, patch

from app.services.icc_code_analysis import (
    analyze_code_for_icc,
    TargetResolution,
    Confidence
)

def test_no_androguard_returns_error():
    with patch("app.services.icc_code_analysis.ANDROGUARD_AVAILABLE", False):
        res = analyze_code_for_icc("dummy/path")
        assert res.status == "error"
        assert "Androguard not available" in res.error

@patch("app.services.icc_code_analysis.os.path.isdir")
@patch("app.services.icc_code_analysis.glob.glob")
def test_no_dex_files_returns_no_dex(mock_glob, mock_isdir):
    mock_isdir.return_value = True
    mock_glob.return_value = []
    
    with patch("app.services.icc_code_analysis.ANDROGUARD_AVAILABLE", True):
        res = analyze_code_for_icc("dummy/path")
        assert res.status == "no_dex"
        assert "No DEX files" in res.error

@patch("app.services.icc_code_analysis.DEX")
@patch("app.services.icc_code_analysis.Analysis")
@patch("builtins.open", new_callable=MagicMock)
@patch("app.services.icc_code_analysis.glob.glob")
@patch("app.services.icc_code_analysis.os.path.isdir")
def test_icc_method_detection(mock_isdir, mock_glob, mock_open, MockAnalysis, MockDEX):
    mock_isdir.return_value = True
    mock_glob.return_value = ["dummy/path/classes.dex"]
    mock_open.return_value.__enter__.return_value.read.return_value = b"fake_dex"
    
    # Mocking androguard Analysis object
    mock_dx = MagicMock()
    MockAnalysis.return_value = mock_dx
    
    # Create a mock method for an ICC call (e.g. startActivity)
    icc_method = MagicMock()
    icc_method.name = "startActivity"
    icc_method.class_name = "Landroid/content/Context;"
    
    # Create a caller method
    caller = MagicMock()
    caller.name = "myCallerMethod"
    caller.class_name = "Lcom/example/MyActivity;"
    
    # The caller has instructions with const-class and const-string
    caller_obj = MagicMock()
    caller_obj.get_code.return_value = True
    
    inst1 = MagicMock()
    inst1.get_name.return_value = "const-class"
    inst1.get_output.return_value = "Lcom/example/TargetActivity;"
    
    inst2 = MagicMock()
    inst2.get_name.return_value = "const-string"
    inst2.get_output.return_value = "android.intent.action.VIEW"
    
    caller_obj.get_instructions.return_value = [inst1, inst2]
    caller.get_method.return_value = caller_obj
    
    # Set xref_from
    icc_method.get_xref_from.return_value = [(MagicMock(), caller, 10)]
    
    mock_dx.get_methods.return_value = [icc_method]
    
    with patch("app.services.icc_code_analysis.ANDROGUARD_AVAILABLE", True):
        res = analyze_code_for_icc("dummy/path", source_package="com.example")
        
        assert res.status == "ok"
        assert len(res.evidence) == 1
        
        ev = res.evidence[0]
        assert ev.operation == "startActivity"
        assert ev.source_package == "com.example"
        assert ev.source_component == "com.example.MyActivity"
        assert ev.target_resolution == TargetResolution.EXPLICIT_COMPONENT
        assert ev.target_component == "com.example.TargetActivity"
        assert ev.target_package == "com.example"
        assert ev.confidence == Confidence.MEDIUM


@pytest.mark.skip(reason="No genuine tiny DEX/APK fixture available without external dependency")
def test_real_apk_fixture_integration():
    # We follow the instruction to skip integration tests if we don't have a small deterministically created real DEX fixture.
    pass
