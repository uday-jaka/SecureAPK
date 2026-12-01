"""Plain-English explanation and install decision helper for non-technical users."""

from __future__ import annotations

from typing import Any, Dict, List

PERMISSION_EXPLANATIONS: Dict[str, str] = {
    "android.permission.INTERNET": "Allows the app to connect to the internet.",
    "android.permission.ACCESS_NETWORK_STATE": "Checks whether Wi-Fi or mobile data is connected.",
    "android.permission.ACCESS_WIFI_STATE": "Views basic Wi-Fi connection info.",
    "android.permission.VIBRATE": "Allows the app to vibrate your device (harmless).",
    "android.permission.WAKE_LOCK": "Keeps the screen or processor awake while running.",
    "android.permission.RECEIVE_BOOT_COMPLETED": "Allows the app to start automatically when your phone turns on.",
    "android.permission.ACCESS_FINE_LOCATION": "Can read your exact GPS location.",
    "android.permission.ACCESS_COARSE_LOCATION": "Can read your approximate city/area location.",
    "android.permission.ACCESS_BACKGROUND_LOCATION": "Can track your location even when the app is closed.",
    "android.permission.CAMERA": "Can take photos or record video using your camera.",
    "android.permission.RECORD_AUDIO": "Can record audio using your microphone.",
    "android.permission.READ_CONTACTS": "Can read your saved phone contacts.",
    "android.permission.WRITE_CONTACTS": "Can modify or add phone contacts.",
    "android.permission.READ_SMS": "Can read your text messages (including OTPs).",
    "android.permission.SEND_SMS": "Can send SMS messages (may incur carrier charges).",
    "android.permission.RECEIVE_SMS": "Can intercept incoming SMS messages.",
    "android.permission.READ_PHONE_STATE": "Can read device identifiers and call state.",
    "android.permission.CALL_PHONE": "Can make phone calls without your confirmation.",
    "android.permission.READ_CALL_LOG": "Can read your phone call history.",
    "android.permission.READ_EXTERNAL_STORAGE": "Can read files, photos, and media on your storage.",
    "android.permission.WRITE_EXTERNAL_STORAGE": "Can modify or delete files on your storage.",
    "android.permission.MANAGE_EXTERNAL_STORAGE": "Requests broad access to all files on your device.",
    "android.permission.GET_ACCOUNTS": "Can see the email/user accounts signed in on your device.",
    "android.permission.BLUETOOTH": "Can connect to nearby Bluetooth devices.",
    "android.permission.BLUETOOTH_ADMIN": "Can discover and pair with Bluetooth devices.",
    "android.permission.POST_NOTIFICATIONS": "Can show notifications on your device.",
    "android.permission.FOREGROUND_SERVICE": "Can run an active task with a visible notification.",
    "android.permission.FOREGROUND_SERVICE_MEDIA_PLAYBACK": "Can play audio/alerts in the background with a visible notification.",
    "android.permission.SCHEDULE_EXACT_ALARM": "Allows the app to schedule exact-time alarms or reminders.",
    "android.permission.USE_FULL_SCREEN_INTENT": "Can display urgent full-screen alerts (such as ringing alarms or calls).",
    "com.android.alarm.permission.SET_ALARM": "Can set or trigger alarms in the device alarm service.",
}


def explain_permission(name: str, protection_level: str = "Unknown") -> str:
    """Return a plain-English description of an Android permission."""
    if name in PERMISSION_EXPLANATIONS:
        return PERMISSION_EXPLANATIONS[name]
    if name.endswith(".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"):
        return "Standard Android internal security permission used by modern apps (safe)."
    level = str(protection_level).lower()
    if level == "dangerous":
        return "Sensitive permission that can access private device data or hardware."
    if level == "normal":
        return "Low-impact system permission for basic app functionality."
    if level == "system":
        return "Android system-level capability for alarms, notifications, or background services."
    if level == "custom":
        return "App-defined internal permission."
    return "Standard permission requested by the app."


def normalize_permission_risk(name: str, protection_level: str = "Unknown", raw_risk: str = "Unknown") -> str:
    """Return a cleaner risk label for known internal/system permissions."""
    if name.endswith(".DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"):
        return "Low"
    if raw_risk and raw_risk != "Unknown":
        return raw_risk
    level = str(protection_level).lower()
    if level in ("normal", "custom"):
        return "Low"
    if level == "system":
        return "Moderate"
    if level == "dangerous":
        return "High"
    return "Low" if name in PERMISSION_EXPLANATIONS else "Unknown"


def _is_launcher_only_activity(ep: Dict[str, Any]) -> bool:
    filters = ep.get("intent_filters", [])
    if not filters:
        return False
    for flt in filters:
        actions = flt.get("actions", [])
        categories = flt.get("categories", [])
        if not (
            "android.intent.action.MAIN" in actions
            and "android.intent.category.LAUNCHER" in categories
        ):
            return False
    return True


def _has_external_intent_filter(ep: Dict[str, Any]) -> bool:
    for flt in ep.get("intent_filters", []):
        actions = flt.get("actions", [])
        categories = flt.get("categories", [])
        if not (
            "android.intent.action.MAIN" in actions
            and "android.intent.category.LAUNCHER" in categories
        ):
            return True
    return False


def build_single_apk_plain_summary(data: Dict[str, Any]) -> Dict[str, Any]:
    """Translate technical static-analysis results into a clear install decision."""
    risk = data.get("risk_assessment") or {}
    raw_score = risk.get("overall_score", 0.0)
    try:
        score = round(min(10.0, max(0.0, float(raw_score))), 1)
    except (TypeError, ValueError):
        score = 0.0

    severity = str(risk.get("severity_label") or "INFO").upper()
    if score >= 8.0 or severity == "CRITICAL":
        verdict = "DO NOT INSTALL"
        verdict_level = "critical"
        verdict_headline = "Critical safety and privacy risks detected."
    elif score >= 5.0 or severity == "HIGH":
        verdict = "NOT RECOMMENDED"
        verdict_level = "high"
        verdict_headline = "Multiple high-risk permissions or exposed surfaces found."
    elif score >= 2.5 or severity == "MEDIUM":
        verdict = "INSTALL WITH CAUTION"
        verdict_level = "caution"
        verdict_headline = "Requests sensitive access or exposes background entry points."
    else:
        verdict = "SAFE TO INSTALL"
        verdict_level = "safe"
        verdict_headline = "No dangerous personal-data permissions or tracking libraries were detected."

    perms = (data.get("permissions") or {}).get("permissions", [])
    dangerous_perms = [
        p for p in perms if str(p.get("protection_level", "")).lower() == "dangerous"
    ]
    priv_findings = (data.get("privacy_findings") or {}).get("findings", [])
    sdks = (data.get("sdk_findings") or {}).get("findings", [])
    tracking_sdks = [
        s for s in sdks if s.get("sdk_name") in {"Firebase", "Facebook SDK", "Google Play Services"}
    ]

    comps = data.get("components") or {}
    all_comps = (
        comps.get("activities", [])
        + comps.get("services", [])
        + comps.get("receivers", [])
        + comps.get("providers", [])
    )
    unprotected_exported = [
        c
        for c in all_comps
        if str(c.get("exported", "")).lower() == "true" and not c.get("permission")
    ]
    entry_points = ((data.get("manifest_icc") or data.get("icc_surface") or {}).get("entry_points")) or []
    launcher_names = {
        ep.get("component_name") for ep in entry_points if _is_launcher_only_activity(ep)
    }
    non_launcher_open = [
        c for c in unprotected_exported if c.get("name") not in launcher_names
    ]
    filter_exposed_unknown = [
        ep
        for ep in entry_points
        if str(ep.get("exported", "")).lower() != "false"
        and not ep.get("permission")
        and _has_external_intent_filter(ep)
        and ep.get("component_name") not in {c.get("name") for c in non_launcher_open}
    ]

    # Build plain-English reasons ("Why this rating?")
    reasons: List[str] = []
    if dangerous_perms:
        names = ", ".join(p.get("name", "").split(".")[-1] for p in dangerous_perms[:5])
        suffix = f" (+{len(dangerous_perms) - 5} more)" if len(dangerous_perms) > 5 else ""
        reasons.append(
            f"Requests {len(dangerous_perms)} sensitive permission(s) ({names}{suffix}) that can access private data or device hardware."
        )
    else:
        reasons.append(
            "Does not ask for sensitive permissions (no Camera, Microphone, Location, Contacts, SMS, or Storage access)."
        )

    if tracking_sdks:
        sdk_names = ", ".join(s.get("sdk_name", "") for s in tracking_sdks)
        reasons.append(
            f"Includes third-party analytics/service libraries ({sdk_names}), which may collect usage data."
        )
    elif sdks:
        sdk_names = ", ".join(s.get("sdk_name", "") for s in sdks)
        reasons.append(f"Uses standard developer libraries ({sdk_names}); no ad/tracking SDKs flagged.")
    else:
        reasons.append("No known ad networks or tracking libraries were detected in the app code.")

    if non_launcher_open:
        reasons.append(
            f"Leaves {len(non_launcher_open)} internal screen or background component(s) open to other apps without a permission lock."
        )
    elif filter_exposed_unknown:
        reasons.append(
            f"Exposes {len(filter_exposed_unknown)} component(s) via intent filters without a permission lock (can be triggered by other apps)."
        )
    elif unprotected_exported:
        reasons.append(
            f"Only the normal home-screen launch entry is open to Android (accounting for the minimal {score}/10 baseline score); no risky hidden doors found."
        )
    else:
        reasons.append("All internal app components are properly restricted from outside access.")

    # Quick everyday checklist
    perm_names = {p.get("name", "") for p in perms}
    has_location = any("LOCATION" in n for n in perm_names)
    has_cam_mic = any(k in n for n in perm_names for k in ("CAMERA", "RECORD_AUDIO"))
    has_contacts_sms = any(k in n for n in perm_names for k in ("CONTACTS", "SMS", "CALL_LOG"))
    has_internet = "android.permission.INTERNET" in perm_names

    safety_checks = [
        {
            "label": "Location Tracking",
            "status": "Requested" if has_location else "None",
            "safe": not has_location,
        },
        {
            "label": "Camera / Microphone",
            "status": "Requested" if has_cam_mic else "None",
            "safe": not has_cam_mic,
        },
        {
            "label": "Contacts / SMS / Calls",
            "status": "Requested" if has_contacts_sms else "None",
            "safe": not has_contacts_sms,
        },
        {
            "label": "Internet Access",
            "status": "Yes" if has_internet else "Offline (No)",
            "safe": not has_internet,
        },
        {
            "label": "Ad / Tracking SDKs",
            "status": f"{len(tracking_sdks)} Found" if tracking_sdks else "None",
            "safe": len(tracking_sdks) == 0,
        },
        {
            "label": "Open Background Doors",
            "status": f"{len(non_launcher_open)} Found" if non_launcher_open else "None",
            "safe": len(non_launcher_open) == 0,
        },
    ]

    permission_items = [
        {
            "name": p.get("name", ""),
            "short_name": p.get("name", "").split(".")[-1],
            "protection_level": p.get("protection_level", "Unknown"),
            "risk": normalize_permission_risk(
                p.get("name", ""),
                p.get("protection_level", "Unknown"),
                p.get("risk", "Unknown"),
            ),
            "plain_meaning": explain_permission(p.get("name", ""), p.get("protection_level", "Unknown")),
        }
        for p in perms
    ]

    return {
        "score": score,
        "max_score": 10.0,
        "severity_label": severity,
        "verdict": verdict,
        "verdict_level": verdict_level,
        "verdict_headline": verdict_headline,
        "reasons": reasons,
        "safety_checks": safety_checks,
        "permission_items": permission_items,
        "privacy_findings_count": len(priv_findings),
        "dangerous_permissions_count": len(dangerous_perms),
    }


def build_multi_apk_plain_summary(data: Dict[str, Any]) -> Dict[str, Any]:
    """Translate Multi-APK cross-app ICC analysis into plain English + technical takeaways."""
    apps = data.get("applications") or []
    graph = data.get("graph") or {}
    edges = graph.get("edges") or []
    chains = data.get("chains") or []
    candidates = data.get("privilege_candidates") or []

    cross_edges = graph.get(
        "cross_app_edges_count",
        sum(1 for e in edges if e.get("is_cross_app")),
    )

    numeric_scores: List[float] = []
    for a in apps:
        if isinstance(a, dict):
            try:
                numeric_scores.append(float(a.get("risk_score")))
            except (TypeError, ValueError):
                pass
    highest_score = round(max(numeric_scores), 1) if numeric_scores else 0.0

    if candidates:
        verdict = "CROSS-APP RISK DETECTED"
        verdict_level = "high"
        verdict_headline = (
            f"Found {len(candidates)} path(s) where one app may trigger an unlocked part of another "
            "app that holds stronger permissions."
        )
    elif cross_edges > 0 or chains:
        verdict = "INTER-APP LINKS FOUND"
        verdict_level = "caution"
        verdict_headline = (
            f"Found {cross_edges} cross-app communication link(s), with no elevated permission misuse detected."
        )
    else:
        verdict = "NO CROSS-APP MISUSE DETECTED"
        verdict_level = "safe"
        verdict_headline = (
            "These apps do not appear to call each other or share unlocked permission escalation paths."
        )

    reasons: List[str] = [
        f"Scanned {len(apps)} APK(s) together (highest individual app risk: {highest_score} / 10)."
    ]
    if cross_edges > 0:
        reasons.append(
            f"Detected {cross_edges} cross-app ICC link(s) and {len(chains)} multi-step intent chain(s) across app boundaries."
        )
    else:
        reasons.append(
            "No static cross-app intent links were found between the uploaded APKs (they appear independent of one another)."
        )

    if candidates:
        c0 = candidates[0]
        src = c0.get("source_package") or c0.get("source_app") or "Source app"
        tgt = c0.get("target_privileged_package") or c0.get("target_app") or "Target app"
        perms = c0.get("relevant_requested_permissions") or []
        short_perms = ", ".join(p.split(".")[-1] for p in perms[:3]) or "elevated permissions"
        reasons.append(
            f"Privilege Escalation Example: {src} can reach an exported component in {tgt}, which holds {short_perms}."
        )
    else:
        reasons.append(
            "No structural privilege-escalation paths were identified across these apps."
        )

    return {
        "verdict": verdict,
        "verdict_level": verdict_level,
        "verdict_headline": verdict_headline,
        "highest_app_risk": highest_score,
        "cross_app_edges_count": cross_edges,
        "chains_count": len(chains),
        "candidates_count": len(candidates),
        "reasons": reasons,
    }

