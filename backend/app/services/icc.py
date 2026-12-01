"""
SecureAPK — Manifest-Level ICC Surface Extraction Service
Block 1.

IMPORTANT SCOPE BOUNDARY
-------------------------
This module extracts MANIFEST-LEVEL ICC surface information only.

It identifies components that are structurally reachable from outside
the application based solely on what AndroidManifest.xml declares.

This is NOT:
  - code-level ICC analysis
  - data-flow / taint analysis
  - privilege-escalation detection
  - proof that any ICC flow exists at runtime

Deeper code/DEX-level ICC and higher-order privilege-escalation analysis
belongs to the next SecureAPK security block.

Output is labelled as "potential ICC entry point" to make the limitation clear.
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
class ICCEntryPoint:
    """
    A component that represents a potential ICC entry point at the manifest level.

    An entry point is identified when:
      - android:exported="true" is explicitly declared, OR
      - an <intent-filter> is present (which Android treats as implicitly
        exported on some API levels — but we do NOT apply that inference here;
        we surface the information for later analysis).

    label
    -----
    "exported_true"        — android:exported="true" explicitly declared
    "has_intent_filter"    — has an intent-filter but exported not explicitly true
    """
    component_name: str
    component_type: ComponentType
    exported:       ExportedStatus
    label:          str                       # "exported_true" | "has_intent_filter"
    permission:     Optional[str] = None      # component-level guard (if any)
    intent_filters: list[IntentFilter] = field(default_factory=list)

    @property
    def actions(self) -> list[str]:
        """Flat list of all intent-filter action names."""
        return [a for f in self.intent_filters for a in f.actions]

    @property
    def categories(self) -> list[str]:
        """Flat list of all intent-filter category names."""
        return [c for f in self.intent_filters for c in f.categories]


@dataclass
class ICCResult:
    """
    Manifest-level ICC surface extracted from a ManifestResult.

    status values
    -------------
    "ok"    — analysis completed
    "error" — input ManifestResult was not in a parseable state
    """
    status:       str = "ok"
    error:        Optional[str] = None
    entry_points: list[ICCEntryPoint] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.entry_points)

    def by_type(self, ctype: ComponentType) -> list[ICCEntryPoint]:
        return [ep for ep in self.entry_points if ep.component_type == ctype]


def _is_entry_point(component: ComponentRecord) -> bool:
    """
    Return True if a component should be surfaced as a potential ICC entry point.

    Criteria (manifest-level only):
      1. android:exported="true" explicitly declared.
      2. One or more <intent-filter> elements present.
         (Intent-filters make a component reachable by implicit intents;
          the actual exported default depends on API level — surfaced here
          for later analysis, not claimed as definitive.)
    """
    return (
        component.exported == ExportedStatus.TRUE
        or len(component.intent_filters) > 0
    )


def _entry_point_label(component: ComponentRecord) -> str:
    if component.exported == ExportedStatus.TRUE:
        return "exported_true"
    return "has_intent_filter"


def analyse_icc_surface(manifest: ManifestResult) -> ICCResult:
    """
    Extract manifest-level ICC surface information from a ManifestResult.

    Parameters
    ----------
    manifest : ManifestResult
        Output of analyse_manifest() or parse_manifest_xml().

    Returns
    -------
    ICCResult
        Always returns a result — never raises.
        Check result.status for "ok" or "error".
    """
    if manifest.status != "ok":
        return ICCResult(
            status="error",
            error=f"Cannot analyse ICC surface: manifest status is '{manifest.status}'",
        )

    entry_points: list[ICCEntryPoint] = []

    for component in manifest.all_components:
        if _is_entry_point(component):
            entry_points.append(
                ICCEntryPoint(
                    component_name = component.name,
                    component_type = component.component_type,
                    exported       = component.exported,
                    label          = _entry_point_label(component),
                    permission     = component.permission,
                    intent_filters = component.intent_filters,
                )
            )

    return ICCResult(entry_points=entry_points)
