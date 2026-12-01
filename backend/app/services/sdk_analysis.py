import os
import glob
from dataclasses import dataclass, field
from typing import List, Optional

try:
    from loguru import logger as _loguru_logger
    _loguru_logger.disable("androguard")
except Exception:
    pass

try:
    from androguard.core.dex import DEX
    ANDROGUARD_AVAILABLE = True
except ImportError:
    ANDROGUARD_AVAILABLE = False

from app.services.manifest import ManifestResult

@dataclass
class SDKFinding:
    sdk_name: str
    matched_signature: str
    evidence: str
    namespace: str
    confidence: str  # "high", "medium", "low"
    status: str      # "detected", "possible", "unknown"
    limitation: str = "Static approximation, version unknown"

@dataclass
class SDKResult:
    status: str = "ok"
    error: Optional[str] = None
    findings: List[SDKFinding] = field(default_factory=list)

SDK_SIGNATURES = {
    "Firebase": ["Lcom/google/firebase/"],
    "Google Play Services": ["Lcom/google/android/gms/"],
    "Facebook SDK": ["Lcom/facebook/"],
    "OkHttp": ["Lokhttp3/"],
    "Retrofit": ["Lretrofit2/"],
    "Gson": ["Lcom/google/gson/"],
    "Kotlin": ["Lkotlin/", "Lkotlinx/"],
    "Glide": ["Lcom/bumptech/glide/"],
    "TensorFlow Lite": ["Lorg/tensorflow/lite/"],
}

def analyze_sdks(extracted_dir: str) -> SDKResult:
    """
    Identify likely third-party SDK/library packages from statically available Dex information.
    """
    if not ANDROGUARD_AVAILABLE:
        return SDKResult(status="error", error="Androguard not available")
        
    dex_files = glob.glob(os.path.join(extracted_dir, "*.dex"))
    if not dex_files:
        return SDKResult(status="no_dex", error="No DEX files found")

    findings = []
    detected_sdks = set()

    for dex_file in dex_files:
        try:
            with open(dex_file, "rb") as f:
                dex_bytes = f.read()
            df = DEX(dex_bytes)
            
            for cls_def in df.get_classes():
                cls_name = cls_def.get_name()  # e.g., "Lcom/google/firebase/FirebaseApp;"
                
                for sdk_name, signatures in SDK_SIGNATURES.items():
                    if sdk_name in detected_sdks:
                        continue
                    for sig in signatures:
                        if cls_name.startswith(sig):
                            detected_sdks.add(sdk_name)
                            findings.append(
                                SDKFinding(
                                    sdk_name=sdk_name,
                                    matched_signature=sig,
                                    evidence=f"Found class {cls_name} matching {sig}",
                                    namespace=sig.strip('L/').replace('/', '.'),
                                    confidence="high",
                                    status="detected"
                                )
                            )
                            break
                            
        except Exception as e:
            pass  # Skip corrupted/unreadable dex files
            
    return SDKResult(status="ok", findings=findings)
