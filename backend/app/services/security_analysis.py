from dataclasses import dataclass, field
from typing import List, Optional

from app.services.components import ComponentsResult
from app.services.permissions import PermissionsResult
from app.services.icc import ICCResult
from app.services.icc_code_analysis import ICCCodeAnalysisResult
from app.services.privilege_analysis import PrivilegeCandidate
from app.services.sdk_analysis import SDKResult

# Try to import ExportedStatus
from app.services.manifest import ExportedStatus

@dataclass
class SecuritySignal:
    signal_id: str
    category: str
    signal: str
    evidence: str
    source: str
    confidence: str
    limitation: str

@dataclass
class SecurityResult:
    signals: List[SecuritySignal] = field(default_factory=list)

def analyze_security(
    components: Optional[ComponentsResult] = None,
    permissions: Optional[PermissionsResult] = None,
    manifest_icc: Optional[ICCResult] = None,
    code_icc: Optional[ICCCodeAnalysisResult] = None,
    privilege_candidates: Optional[List[PrivilegeCandidate]] = None,
    sdk_result: Optional[SDKResult] = None
) -> SecurityResult:
    """
    Normalize security-relevant signals from existing modules.
    """
    signals = []
    signal_id_counter = 1

    if components and components.status == "ok":
        for comp in components.all_components:
            if comp.exported == ExportedStatus.TRUE:
                has_perm = bool(comp.permission)
                if not has_perm:
                    signals.append(
                        SecuritySignal(
                            signal_id=f"SEC-{signal_id_counter}",
                            category="exported components",
                            signal="Exported component without permission barrier",
                            evidence=f"Component {comp.name} is explicitly exported and has no permission requirement.",
                            source="manifest/components",
                            confidence="high",
                            limitation="Exported components are by design accessible; not inherently a vulnerability unless abused."
                        )
                    )
                    signal_id_counter += 1
                else:
                    signals.append(
                        SecuritySignal(
                            signal_id=f"SEC-{signal_id_counter}",
                            category="exported components",
                            signal="Exported component with permission barrier",
                            evidence=f"Component {comp.name} is exported but protected by {comp.permission}.",
                            source="manifest/components",
                            confidence="high",
                            limitation="Barrier effectiveness depends on permission protection level."
                        )
                    )
                    signal_id_counter += 1
            elif comp.exported == ExportedStatus.UNKNOWN:
                signals.append(
                    SecuritySignal(
                        signal_id=f"SEC-{signal_id_counter}",
                        category="exported=UNKNOWN",
                        signal="Component export status unknown",
                        evidence=f"Component {comp.name} lacks explicit exported attribute and may default based on intent filters.",
                        source="manifest/components",
                        confidence="medium",
                        limitation="Requires intent filter analysis to confirm true export status."
                    )
                )
                signal_id_counter += 1

    if manifest_icc and manifest_icc.status == "ok":
        exposed_count = len(manifest_icc.entry_points)
        if exposed_count > 0:
            signals.append(
                SecuritySignal(
                    signal_id=f"SEC-{signal_id_counter}",
                    category="manifest-level ICC exposure",
                    signal="Exposed ICC interfaces detected",
                    evidence=f"{exposed_count} components have intent filters.",
                    source="manifest/icc",
                    confidence="high",
                    limitation="Static presence of intent filters does not prove exploitability."
                )
            )
            signal_id_counter += 1

    if code_icc and code_icc.status == "ok":
        unresolved_count = sum(1 for ev in code_icc.evidence if ev.target_resolution.value == "unresolved")
        if unresolved_count > 0:
            signals.append(
                SecuritySignal(
                    signal_id=f"SEC-{signal_id_counter}",
                    category="unresolved ICC destinations",
                    signal="Unresolved explicit/implicit intents",
                    evidence=f"{unresolved_count} intent operations could not be statically resolved.",
                    source="code/icc",
                    confidence="low",
                    limitation="Static analysis cannot always resolve dynamic intent targets."
                )
            )
            signal_id_counter += 1

    if privilege_candidates:
        for idx, cand in enumerate(privilege_candidates):
            signals.append(
                SecuritySignal(
                    signal_id=f"SEC-{signal_id_counter}",
                    category="potential privilege-escalation candidates",
                    signal="Structural privilege escalation candidate detected",
                    evidence=f"Chain {cand.chain.id} shows potential escalation towards {cand.protected_component}.",
                    source="chain/privilege",
                    confidence="medium",
                    limitation="A structural candidate is an unconfirmed theoretical path, not a confirmed exploit."
                )
            )
            signal_id_counter += 1

    return SecurityResult(signals=signals)
