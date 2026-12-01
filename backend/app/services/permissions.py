"""
SecureAPK — Permission Analysis Service
Block 1.

Takes a ManifestResult and returns a clean structured PermissionsResult.

Scope for this block
---------------------
  - Normalise the raw permission name strings from the manifest.
  - Count total and unique permissions.
  - No risk weights, severity scores, or malware classification here.
    Those belong to the later risk-scoring block.

The output is intentionally minimal and reusable by later SecureAPK stages.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from app.services.manifest import ManifestResult


@dataclass
class PermissionRecord:
    """A single normalised permission entry."""
    name: str                       # fully-qualified permission string
    protection_level: str = "Unknown"
    risk: str = "Unknown"


@dataclass
class PermissionsResult:
    """
    Structured output of permission analysis.

    status values
    -------------
    "ok"     — analysis completed (even if the permission list is empty)
    "error"  — input ManifestResult was not in a parseable state
    """
    status:      str = "ok"
    error:       Optional[str] = None
    permissions: list[PermissionRecord] = field(default_factory=list)

    @property
    def count(self) -> int:
        """Total number of declared permissions."""
        return len(self.permissions)

    @property
    def unique_names(self) -> list[str]:
        """Deduplicated, sorted permission name strings."""
        return sorted(set(p.name for p in self.permissions))


# A minimal defensible set of standard dangerous permissions based on Android documentation
STANDARD_DANGEROUS = {
    "android.permission.READ_CALENDAR",
    "android.permission.WRITE_CALENDAR",
    "android.permission.CAMERA",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.CALL_PHONE",
    "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.ADD_VOICEMAIL",
    "android.permission.USE_SIP",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.BODY_SENSORS",
    "android.permission.BODY_SENSORS_BACKGROUND",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.RECEIVE_MMS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
}

# A minimal defensible set of standard normal permissions
STANDARD_NORMAL = {
    "android.permission.ACCESS_LOCATION_EXTRA_COMMANDS",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.ACCESS_NOTIFICATION_POLICY",
    "android.permission.ACCESS_WIFI_STATE",
    "android.permission.BLUETOOTH",
    "android.permission.BLUETOOTH_ADMIN",
    "android.permission.BROADCAST_STICKY",
    "android.permission.CHANGE_NETWORK_STATE",
    "android.permission.CHANGE_WIFI_MULTICAST_STATE",
    "android.permission.CHANGE_WIFI_STATE",
    "android.permission.DISABLE_KEYGUARD",
    "android.permission.EXPAND_STATUS_BAR",
    "android.permission.FOREGROUND_SERVICE",
    "android.permission.GET_PACKAGE_SIZE",
    "android.permission.INSTALL_SHORTCUT",
    "android.permission.INTERNET",
    "android.permission.KILL_BACKGROUND_PROCESSES",
    "android.permission.MANAGE_OWN_CALLS",
    "android.permission.MODIFY_AUDIO_SETTINGS",
    "android.permission.NFC",
    "android.permission.READ_SYNC_SETTINGS",
    "android.permission.READ_SYNC_STATS",
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.REORDER_TASKS",
    "android.permission.REQUEST_COMPANION_RUN_IN_BACKGROUND",
    "android.permission.REQUEST_COMPANION_USE_DATA_IN_BACKGROUND",
    "android.permission.REQUEST_DELETE_PACKAGES",
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    "android.permission.SET_ALARM",
    "android.permission.SET_WALLPAPER",
    "android.permission.SET_WALLPAPER_HINTS",
    "android.permission.TRANSMIT_IR",
    "android.permission.USE_BIOMETRIC",
    "android.permission.USE_FINGERPRINT",
    "android.permission.VIBRATE",
    "android.permission.WAKE_LOCK",
    "android.permission.WRITE_SYNC_SETTINGS",
}

def analyse_permissions(manifest: ManifestResult) -> PermissionsResult:
    """
    Extract and normalise permissions from a ManifestResult.
    Classify based on known standard permissions and custom definitions.

    Parameters
    ----------
    manifest : ManifestResult
        Output of analyse_manifest() or parse_manifest_xml().

    Returns
    -------
    PermissionsResult
        Always returns a result — never raises.
    """
    if manifest.status != "ok":
        return PermissionsResult(
            status="error",
            error=f"Cannot analyse permissions: manifest status is '{manifest.status}'",
        )

    records = []
    
    defined_custom_perms = set(p.strip() for p in manifest.custom_permissions if p.strip())
    pkg_name = manifest.package or ""
    
    for name in manifest.permissions:
        name = name.strip()
        if not name:
            continue
            
        protection_level = "Unknown"
        risk = "Unknown"
        
        if name in STANDARD_DANGEROUS:
            protection_level = "Dangerous"
            risk = "High"
        elif name in STANDARD_NORMAL:
            protection_level = "Normal"
            risk = "Low"
        elif name.startswith("android.permission."):
            # It is a standard permission but we don't have it in our minimal list, 
            # we classify it as Android standard but risk unknown.
            protection_level = "System"
            risk = "Unknown"
        elif name in defined_custom_perms:
            protection_level = "Custom"
            risk = "Unknown"
        elif pkg_name and name.startswith(pkg_name):
            protection_level = "Custom"
            risk = "Unknown"
        
        records.append(PermissionRecord(
            name=name,
            protection_level=protection_level,
            risk=risk
        ))

    return PermissionsResult(permissions=records)
