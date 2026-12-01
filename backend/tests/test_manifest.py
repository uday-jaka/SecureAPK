"""
SecureAPK — Tests for manifest, permissions, components, ICC, and analyzer services.
Block 1.

Test organisation
-----------------
Section A  — parse_manifest_xml()        plain-XML unit tests (no AXML needed)
Section B  — decode_axml() integration   AXML decoder layer
Section C  — analyse_manifest()          orchestrator (plain-XML path + failure paths)
Section D  — analyse_permissions()       permission service
Section E  — analyse_components()        component service
Section F  — analyse_icc_surface()       ICC surface service
Section G  — analyse_apk()              unified analyzer

AXML integration note
---------------------
No real binary AXML fixture is available in this repository (no aapt2/apktool
and no encoder in the axml==0.0.2 package).  The decode_axml() function is
therefore tested by:
  1. Confirming it raises ValueError on clearly invalid bytes.
  2. Confirming AXMLPrinter.is_valid() returns False on junk data.
  3. A skip-marked placeholder for a full round-trip integration test that
     requires a real binary AXML fixture.
The AXML-detection + routing path in analyse_manifest() is tested via mocking.

All parser-layer tests use hand-written plain XML fixtures.
"""

from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Optional
from unittest.mock import patch

import pytest

from app.services.analyzer   import AnalysisResult, analyse_apk
from app.services.components import ComponentsResult, analyse_components
from app.services.icc        import ICCResult, ICCEntryPoint, analyse_icc_surface
from app.services.manifest   import (
    ComponentType,
    ExportedStatus,
    ManifestResult,
    analyse_manifest,
    decode_axml,
    parse_manifest_xml,
)
from app.services.permissions import PermissionsResult, analyse_permissions


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

_NS = "http://schemas.android.com/apk/res/android"

def _xml(body: str, *, package: str = "com.example.app") -> bytes:
    """
    Wrap *body* in a <manifest> root element and return UTF-8 bytes.
    Uses the android: namespace so attribute look-up matches the real decoder
    output format (namespaced attributes).

    Note: the XML declaration must start at byte 0, so we build the string
    without dedent-induced leading whitespace and lstrip() before encoding.
    """
    doc = (
        f'<?xml version="1.0" encoding="utf-8"?>\n'
        f'<manifest xmlns:android="{_NS}"\n'
        f'          package="{package}"\n'
        f'          android:versionCode="7"\n'
        f'          android:versionName="1.2.3">\n'
        f'  {body}\n'
        f'</manifest>\n'
    )
    return doc.encode()


def _plain_manifest_in(tmp_path: Path, xml_content: bytes) -> Path:
    """Write *xml_content* as AndroidManifest.xml into *tmp_path*."""
    p = tmp_path / "AndroidManifest.xml"
    p.write_bytes(xml_content)
    return tmp_path


# ─────────────────────────────────────────────────────────────────────────────
# Section A — parse_manifest_xml() unit tests  (plain XML, no AXML)
# ─────────────────────────────────────────────────────────────────────────────

class TestParseManifestXml:

    def test_valid_manifest_returns_ok(self):
        result = parse_manifest_xml(_xml(""))
        assert result.status == "ok"
        assert result.error is None

    # ── Package / identity ────────────────────────────────────────────────────

    def test_package_name(self):
        result = parse_manifest_xml(_xml("", package="com.test.pkg"))
        assert result.package == "com.test.pkg"

    def test_version_code(self):
        result = parse_manifest_xml(_xml(""))
        assert result.version_code == "7"

    def test_version_name(self):
        result = parse_manifest_xml(_xml(""))
        assert result.version_name == "1.2.3"

    def test_application_label(self):
        xml = _xml(f'<application android:label="My App" />')
        result = parse_manifest_xml(xml)
        assert result.label == "My App"

    def test_no_application_label_is_none(self):
        result = parse_manifest_xml(_xml("<application />"))
        assert result.label is None

    # ── SDK versions ──────────────────────────────────────────────────────────

    def test_min_sdk_version(self):
        xml = _xml('<uses-sdk android:minSdkVersion="21" />')
        result = parse_manifest_xml(xml)
        assert result.min_sdk == "21"

    def test_target_sdk_version(self):
        xml = _xml('<uses-sdk android:targetSdkVersion="33" />')
        result = parse_manifest_xml(xml)
        assert result.target_sdk == "33"

    def test_missing_uses_sdk_leaves_none(self):
        result = parse_manifest_xml(_xml(""))
        assert result.min_sdk is None
        assert result.target_sdk is None

    # ── Permissions ───────────────────────────────────────────────────────────

    def test_single_permission(self):
        xml = _xml('<uses-permission android:name="android.permission.INTERNET" />')
        result = parse_manifest_xml(xml)
        assert "android.permission.INTERNET" in result.permissions

    def test_multiple_permissions(self):
        xml = _xml("""
            <uses-permission android:name="android.permission.CAMERA" />
            <uses-permission android:name="android.permission.RECORD_AUDIO" />
            <uses-permission android:name="android.permission.READ_CONTACTS" />
        """)
        result = parse_manifest_xml(xml)
        assert len(result.permissions) == 3
        assert "android.permission.CAMERA" in result.permissions
        assert "android.permission.READ_CONTACTS" in result.permissions

    def test_no_permissions_returns_empty_list(self):
        result = parse_manifest_xml(_xml(""))
        assert result.permissions == []

    # ── Activities ────────────────────────────────────────────────────────────

    def test_activity_detected(self):
        xml = _xml('<application><activity android:name=".MainActivity" /></application>')
        result = parse_manifest_xml(xml)
        assert len(result.activities) == 1
        assert result.activities[0].name == ".MainActivity"
        assert result.activities[0].component_type == ComponentType.ACTIVITY

    def test_multiple_activities(self):
        xml = _xml("""
            <application>
              <activity android:name=".ActivityA" />
              <activity android:name=".ActivityB" />
            </application>
        """)
        result = parse_manifest_xml(xml)
        assert len(result.activities) == 2

    # ── Services ─────────────────────────────────────────────────────────────

    def test_service_detected(self):
        xml = _xml('<application><service android:name=".MyService" /></application>')
        result = parse_manifest_xml(xml)
        assert len(result.services) == 1
        assert result.services[0].name == ".MyService"
        assert result.services[0].component_type == ComponentType.SERVICE

    # ── Receivers ────────────────────────────────────────────────────────────

    def test_receiver_detected(self):
        xml = _xml('<application><receiver android:name=".BootReceiver" /></application>')
        result = parse_manifest_xml(xml)
        assert len(result.receivers) == 1
        assert result.receivers[0].name == ".BootReceiver"
        assert result.receivers[0].component_type == ComponentType.RECEIVER

    # ── Providers ────────────────────────────────────────────────────────────

    def test_provider_detected(self):
        xml = _xml('<application><provider android:name=".DataProvider" /></application>')
        result = parse_manifest_xml(xml)
        assert len(result.providers) == 1
        assert result.providers[0].name == ".DataProvider"
        assert result.providers[0].component_type == ComponentType.PROVIDER

    # ── Exported status ───────────────────────────────────────────────────────

    def test_exported_true(self):
        xml = _xml('<application><activity android:name=".A" android:exported="true" /></application>')
        result = parse_manifest_xml(xml)
        assert result.activities[0].exported == ExportedStatus.TRUE

    def test_exported_false(self):
        xml = _xml('<application><activity android:name=".A" android:exported="false" /></application>')
        result = parse_manifest_xml(xml)
        assert result.activities[0].exported == ExportedStatus.FALSE

    def test_exported_absent_is_unknown(self):
        xml = _xml('<application><activity android:name=".A" /></application>')
        result = parse_manifest_xml(xml)
        assert result.activities[0].exported == ExportedStatus.UNKNOWN

    def test_exported_false_is_not_unknown(self):
        xml = _xml('<application><activity android:name=".A" android:exported="false" /></application>')
        result = parse_manifest_xml(xml)
        assert result.activities[0].exported != ExportedStatus.UNKNOWN

    # ── Component-level permission ────────────────────────────────────────────

    def test_component_level_permission(self):
        xml = _xml("""
            <application>
              <service android:name=".SecureService"
                       android:permission="com.example.PERM" />
            </application>
        """)
        result = parse_manifest_xml(xml)
        assert result.services[0].permission == "com.example.PERM"

    def test_no_component_permission_is_none(self):
        xml = _xml('<application><service android:name=".Svc" /></application>')
        result = parse_manifest_xml(xml)
        assert result.services[0].permission is None

    # ── Intent filters ────────────────────────────────────────────────────────

    def test_single_intent_filter(self):
        xml = _xml("""
            <application>
              <activity android:name=".Main">
                <intent-filter>
                  <action android:name="android.intent.action.MAIN" />
                  <category android:name="android.intent.category.LAUNCHER" />
                </intent-filter>
              </activity>
            </application>
        """)
        result = parse_manifest_xml(xml)
        act = result.activities[0]
        assert len(act.intent_filters) == 1
        assert "android.intent.action.MAIN" in act.intent_filters[0].actions
        assert "android.intent.category.LAUNCHER" in act.intent_filters[0].categories

    def test_multiple_intent_filters(self):
        xml = _xml("""
            <application>
              <activity android:name=".Multi">
                <intent-filter>
                  <action android:name="android.intent.action.MAIN" />
                </intent-filter>
                <intent-filter>
                  <action android:name="android.intent.action.VIEW" />
                </intent-filter>
              </activity>
            </application>
        """)
        result = parse_manifest_xml(xml)
        assert len(result.activities[0].intent_filters) == 2

    def test_intent_filter_actions(self):
        xml = _xml("""
            <application>
              <receiver android:name=".Recv">
                <intent-filter>
                  <action android:name="android.intent.action.BOOT_COMPLETED" />
                  <action android:name="android.intent.action.PACKAGE_ADDED" />
                </intent-filter>
              </receiver>
            </application>
        """)
        result = parse_manifest_xml(xml)
        actions = result.receivers[0].intent_filters[0].actions
        assert "android.intent.action.BOOT_COMPLETED" in actions
        assert "android.intent.action.PACKAGE_ADDED" in actions

    def test_intent_filter_categories(self):
        xml = _xml("""
            <application>
              <activity android:name=".A">
                <intent-filter>
                  <action android:name="android.intent.action.MAIN" />
                  <category android:name="android.intent.category.LAUNCHER" />
                  <category android:name="android.intent.category.DEFAULT" />
                </intent-filter>
              </activity>
            </application>
        """)
        result = parse_manifest_xml(xml)
        cats = result.activities[0].intent_filters[0].categories
        assert "android.intent.category.LAUNCHER" in cats
        assert "android.intent.category.DEFAULT" in cats

    def test_intent_filter_data_scheme_and_host(self):
        xml = _xml("""
            <application>
              <activity android:name=".DeepLink">
                <intent-filter>
                  <action android:name="android.intent.action.VIEW" />
                  <data android:scheme="https" android:host="example.com" />
                </intent-filter>
              </activity>
            </application>
        """)
        result = parse_manifest_xml(xml)
        data = result.activities[0].intent_filters[0].data
        assert len(data) == 1
        assert data[0].scheme == "https"
        assert data[0].host == "example.com"

    def test_intent_filter_data_all_attributes(self):
        xml = _xml(f"""
            <application>
              <activity android:name=".A">
                <intent-filter>
                  <data android:scheme="content"
                        android:host="com.example"
                        android:port="8080"
                        android:path="/files"
                        android:pathPrefix="/prefix"
                        android:pathPattern="/pat*"
                        android:mimeType="image/png" />
                </intent-filter>
              </activity>
            </application>
        """)
        result = parse_manifest_xml(xml)
        d = result.activities[0].intent_filters[0].data[0]
        assert d.scheme       == "content"
        assert d.host         == "com.example"
        assert d.port         == "8080"
        assert d.path         == "/files"
        assert d.path_prefix  == "/prefix"
        assert d.path_pattern == "/pat*"
        assert d.mime_type    == "image/png"

    def test_no_intent_filters_returns_empty_list(self):
        xml = _xml('<application><activity android:name=".A" /></application>')
        result = parse_manifest_xml(xml)
        assert result.activities[0].intent_filters == []

    # ── Malformed XML ─────────────────────────────────────────────────────────

    def test_malformed_xml_returns_xml_error(self):
        result = parse_manifest_xml(b"<not valid xml <<>>")
        assert result.status == "xml_error"

    def test_malformed_xml_has_error_message(self):
        result = parse_manifest_xml(b"<unclosed>")
        assert result.error is not None
        assert len(result.error) > 0

    def test_empty_bytes_returns_xml_error(self):
        result = parse_manifest_xml(b"")
        assert result.status == "xml_error"

    def test_xml_error_has_no_components(self):
        result = parse_manifest_xml(b"<bad>")
        assert result.activities == []
        assert result.permissions == []


# ─────────────────────────────────────────────────────────────────────────────
# Section B — decode_axml() integration
# ─────────────────────────────────────────────────────────────────────────────

class TestDecodeAxml:

    def test_junk_bytes_raises_value_error(self):
        """Non-AXML bytes must raise ValueError (not crash silently)."""
        with pytest.raises(ValueError, match="not valid AXML|empty"):
            decode_axml(b"\x00\x00\x00\x00garbage")

    def test_empty_bytes_raises(self):
        with pytest.raises((ValueError, Exception)):
            decode_axml(b"")

    def test_plain_xml_bytes_raise(self):
        """Plain text XML is not binary AXML and must be rejected by the decoder."""
        plain = b"<?xml version='1.0'?><manifest />"
        with pytest.raises((ValueError, Exception)):
            decode_axml(plain)

    @pytest.mark.skip(
        reason=(
            "No binary AXML fixture available: the axml==0.0.2 package provides "
            "no encoder, and aapt2/apktool are not present in this environment. "
            "A full decode_axml() round-trip test requires a pre-built binary "
            "AndroidManifest.xml from a real APK. Add the fixture to "
            "backend/tests/fixtures/AndroidManifest.bin and remove this skip."
        )
    )
    def test_real_axml_round_trip(self):
        """
        Full integration: decode_axml(real_binary_axml) -> XML bytes parseable by ET.
        Requires backend/tests/fixtures/AndroidManifest.bin — a real AXML file
        extracted from a real APK.
        """
        fixture = Path(__file__).parent / "fixtures" / "AndroidManifest.bin"
        raw = fixture.read_bytes()
        xml_bytes = decode_axml(raw)
        assert xml_bytes.startswith(b"<?xml") or xml_bytes.strip().startswith(b"<")
        import xml.etree.ElementTree as ET
        root = ET.fromstring(xml_bytes)
        assert root.tag == "manifest" or "manifest" in root.tag


# ─────────────────────────────────────────────────────────────────────────────
# Section C — analyse_manifest() orchestrator
# ─────────────────────────────────────────────────────────────────────────────

class TestAnalyseManifest:

    def test_missing_manifest_returns_missing(self, tmp_path):
        result = analyse_manifest(tmp_path)
        assert result.status == "missing"

    def test_missing_manifest_error_message(self, tmp_path):
        result = analyse_manifest(tmp_path)
        assert result.error is not None
        assert "AndroidManifest.xml" in result.error

    def test_plain_xml_manifest_parsed_ok(self, tmp_path):
        _plain_manifest_in(tmp_path, _xml(""))
        result = analyse_manifest(tmp_path)
        assert result.status == "ok"
        assert result.package == "com.example.app"

    def test_plain_xml_with_components(self, tmp_path):
        xml = _xml("""
            <uses-permission android:name="android.permission.INTERNET" />
            <application>
              <activity android:name=".Main" android:exported="true">
                <intent-filter>
                  <action android:name="android.intent.action.MAIN" />
                </intent-filter>
              </activity>
            </application>
        """)
        _plain_manifest_in(tmp_path, xml)
        result = analyse_manifest(tmp_path)
        assert result.status == "ok"
        assert len(result.activities) == 1
        assert result.activities[0].exported == ExportedStatus.TRUE

    def test_malformed_xml_manifest_returns_xml_error(self, tmp_path):
        _plain_manifest_in(tmp_path, b"<this is not xml >>>")
        result = analyse_manifest(tmp_path)
        assert result.status == "xml_error"

    def test_axml_magic_bytes_routes_to_decoder(self, tmp_path):
        """
        A file starting with the AXML magic bytes must be routed through
        decode_axml(). We mock decode_axml to return known plain XML so the
        test does not require a real binary fixture.
        """
        axml_magic = b"\x03\x00\x08\x00" + b"\x00" * 100   # magic + dummy payload
        manifest_path = tmp_path / "AndroidManifest.xml"
        manifest_path.write_bytes(axml_magic)

        known_xml = _xml('<application android:label="Mocked" />')
        with patch("app.services.manifest.decode_axml", return_value=known_xml) as mock_dec:
            result = analyse_manifest(tmp_path)

        mock_dec.assert_called_once()
        assert result.status == "ok"
        assert result.label == "Mocked"

    def test_axml_magic_decode_failure_returns_axml_error(self, tmp_path):
        """If decode_axml raises, analyse_manifest must return axml_error."""
        axml_magic = b"\x03\x00\x08\x00" + b"\x00" * 50
        manifest_path = tmp_path / "AndroidManifest.xml"
        manifest_path.write_bytes(axml_magic)

        with patch("app.services.manifest.decode_axml", side_effect=ValueError("bad AXML")):
            result = analyse_manifest(tmp_path)

        assert result.status == "axml_error"
        assert "bad AXML" in result.error

    def test_graceful_on_non_directory(self, tmp_path):
        """analyse_manifest on a non-existent path must not raise."""
        fake_dir = tmp_path / "does_not_exist"
        result = analyse_manifest(fake_dir)
        assert result.status == "missing"


# ─────────────────────────────────────────────────────────────────────────────
# Section D — analyse_permissions()
# ─────────────────────────────────────────────────────────────────────────────

class TestAnalysePermissions:

    def _manifest_with_perms(self, *perms: str) -> ManifestResult:
        lines = "\n".join(
            f'<uses-permission android:name="{p}" />' for p in perms
        )
        return parse_manifest_xml(_xml(lines))

    def test_ok_status(self):
        m = self._manifest_with_perms("android.permission.INTERNET")
        r = analyse_permissions(m)
        assert r.status == "ok"

    def test_permission_count(self):
        m = self._manifest_with_perms("android.permission.CAMERA", "android.permission.RECORD_AUDIO")
        r = analyse_permissions(m)
        assert r.count == 2

    def test_permission_names(self):
        m = self._manifest_with_perms("android.permission.CAMERA")
        r = analyse_permissions(m)
        assert r.permissions[0].name == "android.permission.CAMERA"

    def test_unique_names_deduplicated(self):
        m = self._manifest_with_perms("android.permission.CAMERA", "android.permission.CAMERA")
        r = analyse_permissions(m)
        assert len(r.unique_names) == 1

    def test_failed_manifest_returns_error(self):
        bad = ManifestResult(status="xml_error", error="broken")
        r = analyse_permissions(bad)
        assert r.status == "error"

    def test_empty_permissions(self):
        m = parse_manifest_xml(_xml(""))
        r = analyse_permissions(m)
        assert r.count == 0
        assert r.status == "ok"


# ─────────────────────────────────────────────────────────────────────────────
# Section E — analyse_components()
# ─────────────────────────────────────────────────────────────────────────────

class TestAnalyseComponents:

    def _manifest_with(self, app_body: str) -> ManifestResult:
        return parse_manifest_xml(_xml(f"<application>{app_body}</application>"))

    def test_ok_status(self):
        r = analyse_components(self._manifest_with('<activity android:name=".A" />'))
        assert r.status == "ok"

    def test_activities_grouped(self):
        m = self._manifest_with('<activity android:name=".A" /><activity android:name=".B" />')
        r = analyse_components(m)
        assert len(r.activities) == 2

    def test_services_grouped(self):
        m = self._manifest_with('<service android:name=".Svc" />')
        r = analyse_components(m)
        assert len(r.services) == 1

    def test_receivers_grouped(self):
        m = self._manifest_with('<receiver android:name=".Recv" />')
        r = analyse_components(m)
        assert len(r.receivers) == 1

    def test_providers_grouped(self):
        m = self._manifest_with('<provider android:name=".Prov" />')
        r = analyse_components(m)
        assert len(r.providers) == 1

    def test_all_components_flat(self):
        body = (
            '<activity android:name=".A" />'
            '<service android:name=".S" />'
            '<receiver android:name=".R" />'
            '<provider android:name=".P" />'
        )
        r = analyse_components(self._manifest_with(body))
        assert len(r.all_components) == 4

    def test_exported_true_in_exported_components(self):
        m = self._manifest_with('<activity android:name=".A" android:exported="true" />')
        r = analyse_components(m)
        assert len(r.exported_components) == 1

    def test_exported_false_not_in_exported_components(self):
        m = self._manifest_with('<activity android:name=".A" android:exported="false" />')
        r = analyse_components(m)
        assert len(r.exported_components) == 0

    def test_unknown_export_in_unknown_list(self):
        m = self._manifest_with('<activity android:name=".A" />')
        r = analyse_components(m)
        assert len(r.unknown_export_components) == 1

    def test_by_type(self):
        body = '<activity android:name=".A" /><service android:name=".S" />'
        r = analyse_components(self._manifest_with(body))
        assert len(r.by_type(ComponentType.ACTIVITY)) == 1
        assert len(r.by_type(ComponentType.SERVICE)) == 1

    def test_failed_manifest_returns_error(self):
        bad = ManifestResult(status="missing", error="no file")
        r = analyse_components(bad)
        assert r.status == "error"


# ─────────────────────────────────────────────────────────────────────────────
# Section F — analyse_icc_surface()
# ─────────────────────────────────────────────────────────────────────────────

class TestAnalyseIccSurface:

    def _manifest_with(self, app_body: str) -> ManifestResult:
        return parse_manifest_xml(_xml(f"<application>{app_body}</application>"))

    def test_ok_status(self):
        r = analyse_icc_surface(self._manifest_with(""))
        assert r.status == "ok"

    def test_exported_true_is_entry_point(self):
        m = self._manifest_with('<activity android:name=".A" android:exported="true" />')
        r = analyse_icc_surface(m)
        assert r.count == 1
        assert r.entry_points[0].label == "exported_true"

    def test_has_intent_filter_is_entry_point(self):
        m = self._manifest_with("""
            <activity android:name=".A">
              <intent-filter>
                <action android:name="android.intent.action.VIEW" />
              </intent-filter>
            </activity>
        """)
        r = analyse_icc_surface(m)
        assert r.count == 1
        assert r.entry_points[0].label == "has_intent_filter"

    def test_exported_false_no_filter_not_entry_point(self):
        m = self._manifest_with('<activity android:name=".A" android:exported="false" />')
        r = analyse_icc_surface(m)
        assert r.count == 0

    def test_unknown_export_no_filter_not_entry_point(self):
        m = self._manifest_with('<activity android:name=".A" />')
        r = analyse_icc_surface(m)
        assert r.count == 0

    def test_entry_point_actions(self):
        m = self._manifest_with("""
            <receiver android:name=".R">
              <intent-filter>
                <action android:name="android.intent.action.BOOT_COMPLETED" />
              </intent-filter>
            </receiver>
        """)
        r = analyse_icc_surface(m)
        assert "android.intent.action.BOOT_COMPLETED" in r.entry_points[0].actions

    def test_entry_point_categories(self):
        m = self._manifest_with("""
            <activity android:name=".A">
              <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
              </intent-filter>
            </activity>
        """)
        r = analyse_icc_surface(m)
        assert "android.intent.category.LAUNCHER" in r.entry_points[0].categories

    def test_entry_point_component_type(self):
        m = self._manifest_with('<service android:name=".S" android:exported="true" />')
        r = analyse_icc_surface(m)
        assert r.entry_points[0].component_type == ComponentType.SERVICE

    def test_by_type_filter(self):
        body = (
            '<activity android:name=".A" android:exported="true" />'
            '<service android:name=".S" android:exported="true" />'
        )
        r = analyse_icc_surface(self._manifest_with(body))
        assert len(r.by_type(ComponentType.ACTIVITY)) == 1
        assert len(r.by_type(ComponentType.SERVICE)) == 1

    def test_entry_point_permission_preserved(self):
        m = self._manifest_with(
            '<service android:name=".S" android:exported="true"'
            '         android:permission="com.example.PERM" />'
        )
        r = analyse_icc_surface(m)
        assert r.entry_points[0].permission == "com.example.PERM"

    def test_failed_manifest_returns_error(self):
        bad = ManifestResult(status="axml_error", error="decode failed")
        r = analyse_icc_surface(bad)
        assert r.status == "error"


# ─────────────────────────────────────────────────────────────────────────────
# Section G — analyse_apk() unified analyzer
# ─────────────────────────────────────────────────────────────────────────────

class TestAnalyseApk:

    def _make_dir_with_manifest(self, tmp_path: Path, xml_content: bytes) -> Path:
        (tmp_path / "AndroidManifest.xml").write_bytes(xml_content)
        return tmp_path

    def test_valid_directory_returns_ok(self, tmp_path):
        xml = _xml("""
            <uses-permission android:name="android.permission.INTERNET" />
            <application>
              <activity android:name=".Main" android:exported="true">
                <intent-filter>
                  <action android:name="android.intent.action.MAIN" />
                  <category android:name="android.intent.category.LAUNCHER" />
                </intent-filter>
              </activity>
            </application>
        """)
        d = self._make_dir_with_manifest(tmp_path, xml)
        result = analyse_apk(d)
        assert result.status == "ok"

    def test_all_sub_results_present(self, tmp_path):
        d = self._make_dir_with_manifest(tmp_path, _xml(""))
        result = analyse_apk(d)
        assert result.manifest    is not None
        assert result.permissions is not None
        assert result.components  is not None
        assert result.icc_surface is not None

    def test_manifest_package_propagated(self, tmp_path):
        d = self._make_dir_with_manifest(tmp_path, _xml("", package="com.block1.test"))
        result = analyse_apk(d)
        assert result.manifest.package == "com.block1.test"

    def test_permissions_propagated(self, tmp_path):
        xml = _xml('<uses-permission android:name="android.permission.CAMERA" />')
        d = self._make_dir_with_manifest(tmp_path, xml)
        result = analyse_apk(d)
        assert result.permissions.count == 1

    def test_components_propagated(self, tmp_path):
        xml = _xml('<application><activity android:name=".A" /></application>')
        d = self._make_dir_with_manifest(tmp_path, xml)
        result = analyse_apk(d)
        assert len(result.components.activities) == 1

    def test_icc_surface_propagated(self, tmp_path):
        xml = _xml("""
            <application>
              <activity android:name=".A" android:exported="true" />
            </application>
        """)
        d = self._make_dir_with_manifest(tmp_path, xml)
        result = analyse_apk(d)
        assert result.icc_surface.count == 1

    def test_missing_manifest_returns_manifest_error(self, tmp_path):
        result = analyse_apk(tmp_path)   # empty dir — no manifest
        assert result.status == "manifest_error"

    def test_missing_manifest_sub_results_still_present(self, tmp_path):
        result = analyse_apk(tmp_path)
        assert result.manifest    is not None
        assert result.permissions is not None
        assert result.components  is not None
        assert result.icc_surface is not None

    def test_invalid_directory_path_returns_invalid_input(self, tmp_path):
        fake = tmp_path / "no_such_dir"
        result = analyse_apk(fake)
        assert result.status == "invalid_input"

    def test_string_path_accepted(self, tmp_path):
        """analyse_apk must accept a string path, not just pathlib.Path."""
        d = self._make_dir_with_manifest(tmp_path, _xml(""))
        result = analyse_apk(str(d))
        assert result.status == "ok"

    def test_malformed_manifest_error_propagated(self, tmp_path):
        d = self._make_dir_with_manifest(tmp_path, b"<not valid >>>")
        result = analyse_apk(d)
        assert result.status == "manifest_error"
        assert result.error is not None
