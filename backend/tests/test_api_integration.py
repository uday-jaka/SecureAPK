import pytest
import json
from pathlib import Path
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

@pytest.fixture
def mock_analysis_result(tmp_path, monkeypatch):
    # Create a mock result
    result = {
        "status": "ok",
        "manifest": {
            "status": "ok",
            "package": "com.test.app",
            "min_sdk": "21",
            "target_sdk": "33",
            "shared_user_id": None,
            "permissions": ["android.permission.INTERNET"],
            "activities": [{"name": "MainActivity", "component_type": "activity", "exported": "true", "intent_filters": []}],
            "services": [],
            "receivers": [],
            "providers": []
        },
        "permissions": {
            "status": "ok",
            "permissions": [{"name": "android.permission.INTERNET", "protection_level": "Normal", "risk": "Low"}]
        },
        "components": {
            "status": "ok",
            "activities": [{"name": "MainActivity", "component_type": "activity", "exported": "true"}],
            "services": [],
            "receivers": [],
            "providers": []
        },
        "manifest_icc": {
            "status": "ok",
            "entry_points": [
                {
                    "component_name": "MainActivity",
                    "component_type": "activity",
                    "exported": "true",
                    "label": "exported_true",
                    "intent_filters": [{"actions": ["android.intent.action.MAIN"], "categories": ["android.intent.category.LAUNCHER"], "data": []}]
                }
            ]
        },
        "code_icc": {
            "status": "ok",
            "evidence": []
        },
        "chains": [],
        "privilege_candidates": [
            {
                "candidate_id": "CAND-1",
                "chain_order": 1,
                "chain_nodes": [],
                "chain_edges": [],
                "source_package": "com.source",
                "target_privileged_package": "com.test.app",
                "target_privileged_component": "MainActivity",
                "relevant_requested_permissions": ["android.permission.CAMERA"],
                "relevant_component_permissions": [],
                "exported_status": "true",
                "matched_actions": ["android.intent.action.MAIN"],
                "matched_categories": ["android.intent.category.LAUNCHER"],
                "matched_data": [],
                "reasoning": "Test reasoning",
                "uncertainty_limitations": "Test limitations"
            }
        ],
        "sdk_findings": {
            "status": "ok",
            "findings": [
                {"sdk_name": "TestSDK", "category": "Test", "matched_signature": "Ltest;"}
            ]
        },
        "privacy_findings": {
            "findings": [
                {"finding_id": "PRIV-1", "category": "location access", "signal": "Signal", "evidence": "Evidence", "source": "test", "confidence": "high", "limitation": "none"}
            ]
        },
        "security_findings": {
            "signals": [
                {"signal_id": "SEC-1", "category": "exported components", "signal": "Signal", "evidence": "Evidence", "source": "test", "confidence": "high", "limitation": "none"}
            ]
        },
        "risk_assessment": {
            "overall_score": 7.5,
            "security_score": 1.0,
            "privacy_score": 6.5,
            "exposure_score": 0.0,
            "privilege_score": 0.0,
            "severity_label": "HIGH",
            "factors": []
        }
    }
    
    # We patch orchestrator RESULTS_DIR to tmp_path
    monkeypatch.setattr("app.services.orchestrator.RESULTS_DIR", tmp_path)
    
    with open(tmp_path / "test_apk.json", "w") as f:
        json.dump(result, f)
        
    return result

def test_api_schema_regression(mock_analysis_result):
    """
    Test that the backend actually returns the specific nested fields
    we now explicitly consume in the frontend (the newly matched UI expectations).
    """
    resp = client.get("/api/v1/apk/test_apk")
    assert resp.status_code == 200
    data = resp.json()
    
    # 1. Manifest
    assert data["manifest"]["package"] == "com.test.app"
    assert data["manifest"]["min_sdk"] == "21"
    assert "shared_user_id" in data["manifest"]
    assert data["manifest"]["activities"][0]["exported"] == "true"
    
    # 2. Permissions
    assert data["permissions"]["permissions"][0]["name"] == "android.permission.INTERNET"
    assert "protection_level" in data["permissions"]["permissions"][0]
    assert "risk" in data["permissions"]["permissions"][0]
    
    # 3. ICC
    assert len(data["manifest_icc"]["entry_points"]) == 1
    assert data["manifest_icc"]["entry_points"][0]["component_name"] == "MainActivity"
    
    # 4. Privilege Escalation
    assert len(data["privilege_candidates"]) == 1
    assert data["privilege_candidates"][0]["candidate_id"] == "CAND-1"
    assert "reasoning" in data["privilege_candidates"][0]
    
    # 5. SDK
    assert data["sdk_findings"]["findings"][0]["sdk_name"] == "TestSDK"
    
    # 6. Privacy
    assert data["privacy_findings"]["findings"][0]["category"] == "location access"
    
    # 7. Security
    assert data["security_findings"]["signals"][0]["category"] == "exported components"
    
    # 8. Risk Assessment
    assert data["risk_assessment"]["overall_score"] == 7.5
    assert data["risk_assessment"]["severity_label"] == "HIGH"


def test_missing_apk():
    resp = client.get("/api/v1/apk/does_not_exist")
    assert resp.status_code == 404
