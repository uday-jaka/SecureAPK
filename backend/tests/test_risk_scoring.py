import pytest
from app.services.risk_scoring import calculate_risk
from app.services.privacy_analysis import PrivacyResult, PrivacyFinding
from app.services.security_analysis import SecurityResult, SecuritySignal

def test_empty_analysis_baseline():
    result = calculate_risk()
    assert result.overall_score == 0.0
    assert result.security_score == 0.0
    assert result.severity_label == "INFO"
    assert len(result.factors) == 0

def test_privacy_risk_factor():
    priv = PrivacyResult(
        findings=[
            PrivacyFinding("1", "location access", "sig", "ev", "src", "high", "lim")
        ]
    )
    result = calculate_risk(privacy_result=priv)
    assert result.privacy_score > 0
    assert result.overall_score == result.privacy_score
    assert len(result.factors) == 1
    assert result.factors[0].category == "privacy_risk"

def test_security_risk_factor():
    sec = SecurityResult(
        signals=[
            SecuritySignal("1", "exported components", "Exported component without permission barrier", "ev", "src", "high", "lim")
        ]
    )
    result = calculate_risk(security_result=sec)
    assert result.exposure_score > 0
    assert result.overall_score == result.exposure_score
    assert result.factors[0].category == "exposure_risk"

def test_multiple_factors_aggregate():
    priv = PrivacyResult(
        findings=[
            PrivacyFinding("1", "location access", "sig", "ev", "src", "high", "lim")
        ]
    )
    sec = SecurityResult(
        signals=[
            SecuritySignal("1", "exported components", "Exported component without permission barrier", "ev", "src", "high", "lim")
        ]
    )
    result = calculate_risk(privacy_result=priv, security_result=sec)
    assert result.overall_score == result.privacy_score + result.exposure_score
    assert len(result.factors) == 2
    assert result.severity_label in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
