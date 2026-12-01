from dataclasses import dataclass, field
from typing import List, Optional

from app.services.privacy_analysis import PrivacyResult
from app.services.security_analysis import SecurityResult

@dataclass
class RiskFactor:
    factor_id: str
    category: str
    value: float
    contribution: str
    evidence: str
    limitation: str

@dataclass
class RiskAssessment:
    overall_score: float = 0.0
    max_score: float = 10.0
    security_score: float = 0.0
    privacy_score: float = 0.0
    exposure_score: float = 0.0
    privilege_score: float = 0.0
    severity_label: str = "INFO"
    factors: List[RiskFactor] = field(default_factory=list)

def calculate_risk(
    privacy_result: Optional[PrivacyResult] = None,
    security_result: Optional[SecurityResult] = None
) -> RiskAssessment:
    """
    Build a transparent, explainable scoring foundation.
    The weights are INITIAL DESIGN PARAMETERS. They are NOT scientifically validated.
    """
    factors = []
    factor_id_counter = 1

    security_score = 0.0
    privacy_score = 0.0
    exposure_score = 0.0
    privilege_score = 0.0

    if privacy_result:
        for finding in privacy_result.findings:
            val = 0.5
            if finding.category in ["location access", "camera/microphone access"]:
                val = 1.0
            
            privacy_score += val
            factors.append(
                RiskFactor(
                    factor_id=f"RF-{factor_id_counter}",
                    category="privacy_risk",
                    value=val,
                    contribution=f"+{val} to privacy_score",
                    evidence=finding.evidence,
                    limitation="Not scientifically validated. Weights are initial design parameters."
                )
            )
            factor_id_counter += 1

    if security_result:
        for signal in security_result.signals:
            if signal.category == "exported components" and "without permission" in signal.signal:
                val = 1.0
                exposure_score += val
                factors.append(
                    RiskFactor(
                        factor_id=f"RF-{factor_id_counter}",
                        category="exposure_risk",
                        value=val,
                        contribution=f"+{val} to exposure_score",
                        evidence=signal.evidence,
                        limitation="Not scientifically validated. Weights are initial design parameters."
                    )
                )
                factor_id_counter += 1
            elif signal.category == "potential privilege-escalation candidates":
                val = 2.0
                privilege_score += val
                factors.append(
                    RiskFactor(
                        factor_id=f"RF-{factor_id_counter}",
                        category="privilege_escalation_risk",
                        value=val,
                        contribution=f"+{val} to privilege_score",
                        evidence=signal.evidence,
                        limitation="Not scientifically validated. Weights are initial design parameters."
                    )
                )
                factor_id_counter += 1
            elif signal.category == "manifest-level ICC exposure":
                val = 0.5
                exposure_score += val
                factors.append(
                    RiskFactor(
                        factor_id=f"RF-{factor_id_counter}",
                        category="exposure_risk",
                        value=val,
                        contribution=f"+{val} to exposure_score",
                        evidence=signal.evidence,
                        limitation="Not scientifically validated. Weights are initial design parameters."
                    )
                )
                factor_id_counter += 1
            elif signal.category == "unresolved ICC destinations":
                val = 0.5
                security_score += val
                factors.append(
                    RiskFactor(
                        factor_id=f"RF-{factor_id_counter}",
                        category="security_risk",
                        value=val,
                        contribution=f"+{val} to security_score",
                        evidence=signal.evidence,
                        limitation="Not scientifically validated. Weights are initial design parameters."
                    )
                )
                factor_id_counter += 1

    # Cap scores at some reasonable max or just let them accumulate.
    security_score = round(max(0.0, security_score), 1)
    privacy_score = round(max(0.0, privacy_score), 1)
    exposure_score = round(max(0.0, exposure_score), 1)
    privilege_score = round(max(0.0, privilege_score), 1)

    overall_score = round(min(10.0, security_score + privacy_score + exposure_score + privilege_score), 1)

    severity_label = "INFO"
    if overall_score >= 8.0:
        severity_label = "CRITICAL"
    elif overall_score >= 5.0:
        severity_label = "HIGH"
    elif overall_score >= 2.5:
        severity_label = "MEDIUM"
    elif overall_score > 0:
        severity_label = "LOW"

    return RiskAssessment(
        overall_score=overall_score,
        max_score=10.0,
        security_score=security_score,
        privacy_score=privacy_score,
        exposure_score=exposure_score,
        privilege_score=privilege_score,
        severity_label=severity_label,
        factors=factors
    )
