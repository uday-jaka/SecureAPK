"""
SecureAPK — AndroidManifest Analysis Service
Block 1.

Three independently testable layers
-------------------------------------
  decode_axml(raw_bytes) -> bytes
      Binary AXML  →  plain UTF-8 XML bytes.
      Uses axml==0.0.2 (AXMLPrinter).
      Raises ValueError for invalid / empty AXML; propagates other library errors.

  parse_manifest_xml(xml_bytes) -> ManifestResult
      Plain XML bytes  →  structured dataclasses.
      Uses only stdlib xml.etree.ElementTree.
      Independently testable with hand-written XML fixtures.

  analyse_manifest(extracted_dir) -> ManifestResult
      Orchestrates the above two layers from an extracted APK directory.
      Always returns ManifestResult — never raises.

Exported-status policy
----------------------
  android:exported is preserved exactly as declared:
    "true"  → ExportedStatus.TRUE
    "false" → ExportedStatus.FALSE
    absent  → ExportedStatus.UNKNOWN
  Android-version-dependent default inference is deferred to a later phase.

Security note
-------------
  Static analysis only. The APK is never executed, installed, or decompiled.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

# ── Android XML namespace ─────────────────────────────────────────────────────
# AXMLPrinter encodes all android:* attributes under this namespace URI.
_NS = "{http://schemas.android.com/apk/res/android}"

_MANIFEST_FILENAME = "AndroidManifest.xml"

# Binary AXML chunk-type magic (little-endian uint16 = 0x0003, size uint16 = 0x0008)
_AXML_MAGIC = b"\x03\x00\x08\x00"


# ── Enums ─────────────────────────────────────────────────────────────────────

class ExportedStatus(str, Enum):
    """
    Represents the android:exported attribute state for a component.

    TRUE    — android:exported="true"  explicitly declared.
    FALSE   — android:exported="false" explicitly declared.
    UNKNOWN — android:exported absent from the element.
    """
    TRUE    = "true"
    FALSE   = "false"
    UNKNOWN = "unknown"


class ComponentType(str, Enum):
    ACTIVITY = "activity"
    SERVICE  = "service"
    RECEIVER = "receiver"
    PROVIDER = "provider"


# ── Data structures ───────────────────────────────────────────────────────────

@dataclass
class IntentFilterData:
    """Represents a single <data> element inside an <intent-filter>."""
    scheme:       Optional[str] = None
    host:         Optional[str] = None
    port:         Optional[str] = None
    path:         Optional[str] = None
    path_prefix:  Optional[str] = None
    path_pattern: Optional[str] = None
    mime_type:    Optional[str] = None


@dataclass
class IntentFilter:
    """Represents one <intent-filter> block attached to a component."""
    actions:    list[str]              = field(default_factory=list)
    categories: list[str]             = field(default_factory=list)
    data:       list[IntentFilterData] = field(default_factory=list)


@dataclass
class ComponentRecord:
    """Represents one Android component as declared in the manifest."""
    name:           str
    component_type: ComponentType
    exported:       ExportedStatus     = ExportedStatus.UNKNOWN
    permission:     Optional[str]      = None
    intent_filters: list[IntentFilter] = field(default_factory=list)


@dataclass
class ManifestResult:
    """
    Top-level result of AndroidManifest analysis.

    status values
    -------------
    "ok"         — parsed successfully
    "missing"    — AndroidManifest.xml not found in the extracted directory
    "read_error" — file could not be read
    "axml_error" — binary AXML decoding failed
    "xml_error"  — XML parsing of the decoded (or plain) content failed
    """
    status: str = "ok"
    error:  Optional[str] = None

    # Application identity
    package:      Optional[str] = None
    version_code: Optional[str] = None
    version_name: Optional[str] = None
    label:        Optional[str] = None   # android:label on <application>

    # SDK targeting
    min_sdk:    Optional[str] = None
    target_sdk: Optional[str] = None
    shared_user_id: Optional[str] = None

    # Permissions
    permissions: list[str] = field(default_factory=list)
    custom_permissions: list[str] = field(default_factory=list)

    # Components
    activities: list[ComponentRecord] = field(default_factory=list)
    services:   list[ComponentRecord] = field(default_factory=list)
    receivers:  list[ComponentRecord] = field(default_factory=list)
    providers:  list[ComponentRecord] = field(default_factory=list)

    @property
    def all_components(self) -> list[ComponentRecord]:
        return self.activities + self.services + self.receivers + self.providers


# ── Layer 1 — AXML decoding ───────────────────────────────────────────────────

def decode_axml(raw: bytes) -> bytes:
    """
    Decode Android binary AXML bytes to plain UTF-8 XML bytes.

    Parameters
    ----------
    raw : bytes
        Raw bytes of an AndroidManifest.xml in binary AXML format.

    Returns
    -------
    bytes
        Plain XML bytes (UTF-8), suitable for ET.fromstring().

    Raises
    ------
    ValueError
        If AXMLPrinter reports the data is not valid AXML or the decoded
        XML result is empty.
    Exception
        Any unexpected error from the axml library is propagated so callers
        can classify it appropriately.
    """
    # Local import keeps this layer usable in tests even when axml is patched.
    from axml.axml import AXMLPrinter  # noqa: PLC0415

    printer = AXMLPrinter(raw)

    if not printer.is_valid():
        raise ValueError("AXMLPrinter: binary data is not valid AXML")

    # get_xml() returns UTF-8 bytes; default pretty=True is fine —
    # the subsequent ET parser accepts any well-formed whitespace.
    xml_bytes = printer.get_xml()
    if not xml_bytes:
        raise ValueError("AXMLPrinter: decoded XML is empty")

    return xml_bytes


# ── Layer 2 — XML parsing ─────────────────────────────────────────────────────

def _attr(element: ET.Element, name: str) -> Optional[str]:
    """
    Return android:name attribute value, falling back to the bare (non-NS) name.
    Handles both namespaced and non-namespaced attribute variants.
    """
    return element.get(f"{_NS}{name}") or element.get(name)


def _exported(element: ET.Element) -> ExportedStatus:
    """Parse android:exported, preserving the absent state as UNKNOWN."""
    raw = _attr(element, "exported")
    if raw is None:
        return ExportedStatus.UNKNOWN
    return ExportedStatus.TRUE if raw.lower() == "true" else ExportedStatus.FALSE


def _intent_filters(element: ET.Element) -> list[IntentFilter]:
    """Extract all <intent-filter> children of a component element."""
    result: list[IntentFilter] = []
    for if_el in element.findall("intent-filter"):
        actions    = [_attr(a, "name") or "" for a in if_el.findall("action")]
        categories = [_attr(c, "name") or "" for c in if_el.findall("category")]
        data_items = [
            IntentFilterData(
                scheme       = _attr(d, "scheme"),
                host         = _attr(d, "host"),
                port         = _attr(d, "port"),
                path         = _attr(d, "path"),
                path_prefix  = _attr(d, "pathPrefix"),
                path_pattern = _attr(d, "pathPattern"),
                mime_type    = _attr(d, "mimeType"),
            )
            for d in if_el.findall("data")
        ]
        result.append(IntentFilter(actions=actions, categories=categories, data=data_items))
    return result


def _components(
    app_el: ET.Element,
    tag: str,
    ctype: ComponentType,
) -> list[ComponentRecord]:
    """Parse all component elements of *tag* under an <application> element."""
    return [
        ComponentRecord(
            name           = _attr(el, "name") or "",
            component_type = ctype,
            exported       = _exported(el),
            permission     = _attr(el, "permission"),
            intent_filters = _intent_filters(el),
        )
        for el in app_el.findall(tag)
    ]


def parse_manifest_xml(xml_bytes: bytes) -> ManifestResult:
    """
    Parse plain XML bytes (as produced by decode_axml, or hand-written fixtures)
    into a ManifestResult.

    This is the pure XML-parsing layer — independently testable without AXML.

    Parameters
    ----------
    xml_bytes : bytes
        Well-formed XML, UTF-8 encoded.

    Returns
    -------
    ManifestResult
        status "ok" on success, "xml_error" on any parse failure.
    """
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        return ManifestResult(status="xml_error", error=f"XML parse error: {exc}")
    except Exception as exc:
        return ManifestResult(status="xml_error", error=f"Unexpected XML error: {exc}")

    r = ManifestResult()

    # Package identity
    r.package      = root.get("package")
    r.version_code = _attr(root, "versionCode")
    r.version_name = _attr(root, "versionName")

    # SDK versions
    sdk = root.find("uses-sdk")
    if sdk is not None:
        r.min_sdk    = _attr(sdk, "minSdkVersion")
        r.target_sdk = _attr(sdk, "targetSdkVersion")

    # Permissions
    r.permissions = [_attr(p, "name") or "" for p in root.findall("uses-permission")]
    r.custom_permissions = [_attr(p, "name") or "" for p in root.findall("permission")]

    # Application element
    app = root.find("application")
    if app is not None:
        r.label      = _attr(app, "label")
        r.activities = _components(app, "activity", ComponentType.ACTIVITY)
        r.services   = _components(app, "service",  ComponentType.SERVICE)
        r.receivers  = _components(app, "receiver", ComponentType.RECEIVER)
        r.providers  = _components(app, "provider", ComponentType.PROVIDER)

    return r


# ── Layer 3 — Orchestrator ────────────────────────────────────────────────────

def analyse_manifest(extracted_dir: Path) -> ManifestResult:
    """
    Locate, decode, and parse AndroidManifest.xml from an extracted APK directory.

    Always returns ManifestResult — never raises.
    Check result.status for "ok" or a failure reason.
    """
    manifest_path = extracted_dir / _MANIFEST_FILENAME

    if not manifest_path.exists():
        return ManifestResult(
            status="missing",
            error=f"AndroidManifest.xml not found in {extracted_dir}",
        )

    try:
        raw = manifest_path.read_bytes()
    except OSError as exc:
        return ManifestResult(status="read_error", error=f"Cannot read manifest: {exc}")

    # Detect format: binary AXML vs plain XML.
    # Binary AXML starts with the chunk-type magic 0x0003 0x0008 (little-endian).
    # Plain XML starts with '<' (0x3C).
    # This allows the module to handle both real APK manifests (AXML) and the
    # plain-XML test fixtures written by the extraction test suite.
    if raw[:4] == _AXML_MAGIC:
        try:
            xml_bytes = decode_axml(raw)
        except Exception as exc:
            return ManifestResult(status="axml_error", error=f"AXML decode failed: {exc}")
    else:
        xml_bytes = raw

    return parse_manifest_xml(xml_bytes)
