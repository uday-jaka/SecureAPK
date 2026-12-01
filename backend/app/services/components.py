"""
SecureAPK — Component Analysis Service
Block 1.

Takes a ManifestResult and returns normalised component records grouped by type.

Scope for this block
---------------------
  - Normalise component records from the manifest into a single flat + grouped
    structure reusable by later ICC and security analysis.
  - Preserve exported TRUE / FALSE / UNKNOWN exactly as declared.
  - Do NOT infer Android-version-dependent default exported behaviour.
  - No risk scoring, no privilege-escalation analysis here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from app.services.manifest import (
    ComponentRecord,
    ComponentType,
    ExportedStatus,
    IntentFilter,
    ManifestResult,
)


@dataclass
class ComponentsResult:
    """
    Structured output of component analysis.

    status values
    -------------
    "ok"    — analysis completed
    "error" — input ManifestResult was not in a parseable state
    """
    status: str = "ok"
    error:  Optional[str] = None

    activities: list[ComponentRecord] = field(default_factory=list)
    services:   list[ComponentRecord] = field(default_factory=list)
    receivers:  list[ComponentRecord] = field(default_factory=list)
    providers:  list[ComponentRecord] = field(default_factory=list)

    @property
    def all_components(self) -> list[ComponentRecord]:
        """Flat list of all components across all types."""
        return self.activities + self.services + self.receivers + self.providers

    @property
    def exported_components(self) -> list[ComponentRecord]:
        """Components explicitly declared as exported=true."""
        return [c for c in self.all_components if c.exported == ExportedStatus.TRUE]

    @property
    def unknown_export_components(self) -> list[ComponentRecord]:
        """Components where android:exported was not declared."""
        return [c for c in self.all_components if c.exported == ExportedStatus.UNKNOWN]

    def by_type(self, ctype: ComponentType) -> list[ComponentRecord]:
        """Return all components of a specific type."""
        mapping = {
            ComponentType.ACTIVITY: self.activities,
            ComponentType.SERVICE:  self.services,
            ComponentType.RECEIVER: self.receivers,
            ComponentType.PROVIDER: self.providers,
        }
        return mapping.get(ctype, [])


def analyse_components(manifest: ManifestResult) -> ComponentsResult:
    """
    Normalise and group component records from a ManifestResult.

    Parameters
    ----------
    manifest : ManifestResult
        Output of analyse_manifest() or parse_manifest_xml().

    Returns
    -------
    ComponentsResult
        Always returns a result — never raises.
    """
    if manifest.status != "ok":
        return ComponentsResult(
            status="error",
            error=f"Cannot analyse components: manifest status is '{manifest.status}'",
        )

    return ComponentsResult(
        activities = manifest.activities,
        services   = manifest.services,
        receivers  = manifest.receivers,
        providers  = manifest.providers,
    )
