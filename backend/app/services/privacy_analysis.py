from dataclasses import dataclass, field
from typing import List, Optional

from app.services.permissions import PermissionsResult
from app.services.sdk_analysis import SDKResult
from app.services.icc_code_analysis import ICCCodeAnalysisResult

@dataclass
class PrivacyFinding:
    finding_id: str
    category: str
    signal: str
    evidence: str
    source: str
    confidence: str
    limitation: str

@dataclass
class PrivacyResult:
    findings: List[PrivacyFinding] = field(default_factory=list)

PRIVACY_PERMISSIONS = {
    "android.permission.ACCESS_FINE_LOCATION": "location access",
    "android.permission.ACCESS_COARSE_LOCATION": "location access",
    "android.permission.READ_CONTACTS": "contacts access",
    "android.permission.WRITE_CONTACTS": "contacts access",
    "android.permission.READ_SMS": "messaging/SMS access",
    "android.permission.SEND_SMS": "messaging/SMS access",
    "android.permission.RECEIVE_SMS": "messaging/SMS access",
    "android.permission.READ_PHONE_STATE": "device identifier access",
    "android.permission.CALL_PHONE": "phone/call information",
    "android.permission.RECORD_AUDIO": "camera/microphone access",
    "android.permission.CAMERA": "camera/microphone access",
    "android.permission.READ_EXTERNAL_STORAGE": "storage/media",
    "android.permission.WRITE_EXTERNAL_STORAGE": "storage/media",
    "android.permission.GET_ACCOUNTS": "accounts/identity",
    "android.permission.BLUETOOTH": "Bluetooth/nearby device access",
    "android.permission.BLUETOOTH_ADMIN": "Bluetooth/nearby device access",
}

def analyze_privacy(
    permissions: Optional[PermissionsResult] = None,
    sdk_result: Optional[SDKResult] = None,
    code_analysis: Optional[ICCCodeAnalysisResult] = None
) -> PrivacyResult:
    """
    Static privacy risk analysis.
    Identifies privacy-relevant signals based on permissions, SDKs, and code evidence.
    """
    findings = []
    finding_id_counter = 1

    if permissions and permissions.status == "ok":
        for perm_record in permissions.permissions:
            perm = perm_record.name
            if perm in PRIVACY_PERMISSIONS:
                category = PRIVACY_PERMISSIONS[perm]
                findings.append(
                    PrivacyFinding(
                        finding_id=f"PRIV-{finding_id_counter}",
                        category=category,
                        signal="Sensitive Permission Declared",
                        evidence=f"Manifest declares permission: {perm}",
                        source="manifest/permissions",
                        confidence="medium",
                        limitation="A permission is a privacy-relevant signal, not proof of actual misuse."
                    )
                )
                finding_id_counter += 1

    if sdk_result and sdk_result.status == "ok":
        for sdk in sdk_result.findings:
            if sdk.sdk_name in ["Firebase", "Facebook SDK", "Google Play Services"]:
                findings.append(
                    PrivacyFinding(
                        finding_id=f"PRIV-{finding_id_counter}",
                        category="third-party tracking/analytics indicator",
                        signal=f"Known tracking/analytics SDK: {sdk.sdk_name}",
                        evidence=f"Detected SDK signature: {sdk.matched_signature}",
                        source="code/sdk_detection",
                        confidence="low",
                        limitation="SDK detection does not prove tracking; it is contextual evidence."
                    )
                )
                finding_id_counter += 1

    if code_analysis and code_analysis.status == "ok":
        # In the future, if we detect specific API calls, we could add high-confidence findings here.
        # For now, we remain static and conservative.
        pass

    return PrivacyResult(findings=findings)
