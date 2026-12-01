import pytest
from app.services.permissions import PermissionsResult, PermissionRecord
from app.services.privacy_analysis import analyze_privacy, PrivacyResult, PrivacyFinding
from app.services.sdk_analysis import SDKResult, SDKFinding

def test_privacy_analysis_sensitive_permission():
    perms = PermissionsResult(
        status="ok", 
        permissions=[PermissionRecord(name="android.permission.ACCESS_FINE_LOCATION")]
    )
    result = analyze_privacy(permissions=perms)
    assert len(result.findings) == 1
    assert result.findings[0].category == "location access"
    assert result.findings[0].signal == "Sensitive Permission Declared"
    assert "not proof of actual misuse" in result.findings[0].limitation

def test_privacy_analysis_sdk_tracking():
    sdk = SDKResult(
        status="ok",
        findings=[
            SDKFinding(
                sdk_name="Firebase",
                matched_signature="Lcom/google/firebase/",
                evidence="found",
                namespace="com.google.firebase",
                confidence="high",
                status="detected"
            )
        ]
    )
    result = analyze_privacy(sdk_result=sdk)
    assert len(result.findings) == 1
    assert result.findings[0].category == "third-party tracking/analytics indicator"
    assert "does not prove tracking" in result.findings[0].limitation

def test_privacy_analysis_combined():
    perms = PermissionsResult(status="ok", permissions=[PermissionRecord(name="android.permission.CAMERA")])
    sdk = SDKResult(status="ok", findings=[SDKFinding("Facebook SDK", "sig", "ev", "ns", "high", "detected")])
    result = analyze_privacy(permissions=perms, sdk_result=sdk)
    assert len(result.findings) == 2
