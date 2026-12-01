import pytest
from app.services.manifest import ManifestResult
from app.services.permissions import analyse_permissions, PermissionsResult

def test_permission_classification():
    manifest = ManifestResult(
        status="ok",
        package="com.example.app",
        permissions=[
            "android.permission.CAMERA",  # STANDARD_DANGEROUS
            "android.permission.INTERNET", # STANDARD_NORMAL
            "android.permission.BIND_ACCESSIBILITY_SERVICE", # System/Unknown risk
            "com.example.app.permission.CUSTOM", # Custom (starts with package)
            "com.other.permission.UNKNOWN", # Unknown
            "com.example.defined.PERM", # Custom (defined in manifest)
        ],
        custom_permissions=[
            "com.example.defined.PERM"
        ]
    )

    result = analyse_permissions(manifest)
    assert result.status == "ok"
    assert result.count == 6

    # Verify CAMERA
    camera = next(p for p in result.permissions if p.name == "android.permission.CAMERA")
    assert camera.protection_level == "Dangerous"
    assert camera.risk == "High"

    # Verify INTERNET
    internet = next(p for p in result.permissions if p.name == "android.permission.INTERNET")
    assert internet.protection_level == "Normal"
    assert internet.risk == "Low"

    # Verify BIND_ACCESSIBILITY_SERVICE
    bind = next(p for p in result.permissions if p.name == "android.permission.BIND_ACCESSIBILITY_SERVICE")
    assert bind.protection_level == "System"
    assert bind.risk == "Unknown"

    # Verify package prefix custom permission
    pkg_custom = next(p for p in result.permissions if p.name == "com.example.app.permission.CUSTOM")
    assert pkg_custom.protection_level == "Custom"
    assert pkg_custom.risk == "Unknown"

    # Verify genuinely unknown
    unknown = next(p for p in result.permissions if p.name == "com.other.permission.UNKNOWN")
    assert unknown.protection_level == "Unknown"
    assert unknown.risk == "Unknown"

    # Verify explicitly defined custom permission
    defined_custom = next(p for p in result.permissions if p.name == "com.example.defined.PERM")
    assert defined_custom.protection_level == "Custom"
    assert defined_custom.risk == "Unknown"

def test_permission_analysis_error():
    manifest = ManifestResult(status="error", error="Bad manifest")
    result = analyse_permissions(manifest)
    assert result.status == "error"
    assert "error" in result.error.lower()
