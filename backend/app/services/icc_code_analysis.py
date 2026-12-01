import os
import glob
import re
from enum import Enum
from dataclasses import dataclass, field
from typing import List, Optional, Dict
import logging

try:
    from loguru import logger as _loguru_logger
    _loguru_logger.disable("androguard")
except Exception:
    pass

try:
    from androguard.core.dex import DEX
    from androguard.core.analysis.analysis import Analysis
    ANDROGUARD_AVAILABLE = True
except ImportError:
    ANDROGUARD_AVAILABLE = False

logger = logging.getLogger(__name__)

class TargetResolution(str, Enum):
    EXPLICIT_COMPONENT = "explicit_component"
    EXPLICIT_PACKAGE = "explicit_package"
    IMPLICIT = "implicit"
    UNRESOLVED = "unresolved"

class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

@dataclass
class CodeLevelICCEvidence:
    """
    Focused static evidence that application code creates or sends Android intents.
    Extracted from bytecode/source without guaranteeing runtime execution.
    """
    evidence_id: str
    source_package: str
    source_class: str
    source_method: str
    operation: str
    target_resolution: TargetResolution
    dex_file: str
    
    source_component: Optional[str] = None
    target_package: Optional[str] = None
    target_component: Optional[str] = None
    intent_action: Optional[str] = None
    categories: List[str] = field(default_factory=list)
    data_scheme: Optional[str] = None
    data_host: Optional[str] = None
    data_mime_type: Optional[str] = None
    evidence_details: str = ""
    confidence: Confidence = Confidence.HIGH
    limitations: str = "Static evidence only; does not prove runtime execution."
    uncertainty_limitations: str = "Static evidence only; does not prove runtime execution."

    @property
    def is_explicit(self) -> bool:
        return self.target_resolution in (TargetResolution.EXPLICIT_COMPONENT, TargetResolution.EXPLICIT_PACKAGE)

    @property
    def is_implicit(self) -> bool:
        return self.target_resolution == TargetResolution.IMPLICIT

@dataclass
class ICCCodeAnalysisResult:
    status: str = "ok"
    error: Optional[str] = None
    evidence: List[CodeLevelICCEvidence] = field(default_factory=list)

ICC_METHODS = {
    'startActivity', 'startActivityForResult',
    'startService', 'startForegroundService', 'bindService',
    'sendBroadcast', 'sendBroadcastAsUser', 'sendOrderedBroadcast'
}

def analyze_code_for_icc(target_path: str, source_package: str = "unknown") -> ICCCodeAnalysisResult:
    """
    Perform real static DEX inspection using androguard to find ICC operations.
    `target_path` is typically the directory containing extracted APK files (e.g. classes.dex).
    """
    if not ANDROGUARD_AVAILABLE:
        return ICCCodeAnalysisResult(status="error", error="Androguard not available")
        
    evidence_list = []
    dex_files = []
    
    if os.path.isdir(target_path):
        dex_files = glob.glob(os.path.join(target_path, "*.dex"))
    elif os.path.isfile(target_path) and target_path.endswith(".dex"):
        dex_files = [target_path]
    
    if not dex_files:
        return ICCCodeAnalysisResult(status="no_dex", error="No DEX files found for analysis")

    dx = Analysis()
    d = []
    
    for dex_file in dex_files:
        try:
            with open(dex_file, "rb") as f:
                dex_bytes = f.read()
            df = DEX(dex_bytes)
            dx.add(df)
            d.append(df)
        except Exception as e:
            logger.warning(f"Failed to load DEX {dex_file}: {e}")
            
    if not d:
        return ICCCodeAnalysisResult(status="error", error="Failed to load any DEX files")
        
    dx.create_xref()
    
    evidence_id_counter = 1
    
    for method_analysis in dx.get_methods():
        method_name = method_analysis.name
        if method_name in ICC_METHODS:
            class_name = method_analysis.class_name
            is_framework_class = class_name.startswith(
                ("Landroid/content/", "Landroid/app/", "Landroidx/")
            )
            descriptor = str(getattr(method_analysis, "descriptor", ""))
            is_external_intent_call = (
                getattr(method_analysis, "is_external", lambda: False)() is True
                and "Landroid/content/Intent;" in descriptor
            )
            if not (is_framework_class or is_external_intent_call):
                continue
                
            for caller_class_analysis, caller, offset in method_analysis.get_xref_from():
                caller_class = caller.class_name
                caller_method = caller.name
                
                strings_in_method = set()
                classes_in_method = set()
                
                caller_obj = caller.get_method()
                
                if hasattr(caller_obj, 'get_instructions') and caller_obj.get_code() is not None:
                    for inst in caller_obj.get_instructions():
                        op_name = inst.get_name()
                        if op_name in ('const-string', 'const-string/jumbo'):
                            output = inst.get_output()
                            if output:
                                val = output.split(",", 1)[1].strip() if "," in output else output.strip()
                                strings_in_method.add(val.strip("'\""))
                        elif op_name == 'const-class':
                            output = inst.get_output()
                            if output:
                                val = output.split(",", 1)[1].strip() if "," in output else output.strip()
                                classes_in_method.add(val.strip("'\""))
                                
                target_resolution = TargetResolution.UNRESOLVED
                target_package = None
                target_component = None
                intent_action = None
                
                for cls in classes_in_method:
                    if not cls.startswith('Landroid/'):
                        target_component = cls.strip('L;').replace('/', '.')
                        parts = target_component.split('.')
                        if len(parts) >= 2:
                            target_package = '.'.join(parts[:-1])
                        target_resolution = TargetResolution.EXPLICIT_COMPONENT
                        break
                        
                if target_resolution == TargetResolution.UNRESOLVED:
                    for s in strings_in_method:
                        s = str(s).strip("'\"")
                        if "android.intent.extra." in s or s.startswith("android.resource://"):
                            continue
                        if (
                            "android.intent.action." in s
                            or s.isupper()
                            or re.match(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+){2,}$", s)
                        ):
                            intent_action = s
                            target_resolution = TargetResolution.IMPLICIT
                            break
                            
                source_component = caller_class.strip('L;').replace('/', '.')
                
                ev = CodeLevelICCEvidence(
                    evidence_id=f"EV-{evidence_id_counter}",
                    source_package=source_package,
                    source_class=caller_class,
                    source_method=caller_method,
                    source_component=source_component,
                    operation=method_name,
                    target_resolution=target_resolution,
                    target_package=target_package,
                    target_component=target_component,
                    intent_action=intent_action,
                    dex_file="multiple" if len(dex_files) > 1 else os.path.basename(dex_files[0]),
                    evidence_details=f"Caller: {caller_class}->{caller_method} calls {class_name}->{method_name}",
                    confidence=Confidence.MEDIUM if target_resolution != TargetResolution.UNRESOLVED else Confidence.LOW
                )
                
                evidence_list.append(ev)
                evidence_id_counter += 1
                
    return ICCCodeAnalysisResult(status="ok", evidence=evidence_list)
