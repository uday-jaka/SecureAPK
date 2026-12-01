from enum import Enum
from typing import List, Optional

from app.services.manifest import ComponentRecord, IntentFilter, IntentFilterData


class ManifestCompatibilityResult(str, Enum):
    MATCH = "match"
    NON_MATCH = "non-match"
    INSUFFICIENT_INFORMATION = "insufficient-information"


def check_manifest_compatibility(source_filter: IntentFilter, target_filter: IntentFilter) -> ManifestCompatibilityResult:
    """
    Determine if two receiver components have manifest-level compatibility with a possible implicit intent.
    This does NOT establish that a source sends an intent to a target.
    """
    # Action matching: they must intersect.
    if not source_filter.actions or not target_filter.actions:
        return ManifestCompatibilityResult.INSUFFICIENT_INFORMATION

    s_actions = set(source_filter.actions)
    t_actions = set(target_filter.actions)

    if not s_actions.intersection(t_actions):
        return ManifestCompatibilityResult.NON_MATCH

    # Category matching
    if source_filter.categories and target_filter.categories:
        s_cats = set(source_filter.categories)
        t_cats = set(target_filter.categories)
        if not s_cats.intersection(t_cats):
            return ManifestCompatibilityResult.NON_MATCH

    # Data matching
    if source_filter.data and target_filter.data:
        data_match = False
        insufficient = False
        for s_data in source_filter.data:
            for t_data in target_filter.data:
                res = _is_data_compatible(s_data, t_data)
                if res == ManifestCompatibilityResult.MATCH:
                    data_match = True
                    break
                elif res == ManifestCompatibilityResult.INSUFFICIENT_INFORMATION:
                    insufficient = True
            if data_match:
                break
        
        if data_match:
            return ManifestCompatibilityResult.MATCH
        if insufficient:
            return ManifestCompatibilityResult.INSUFFICIENT_INFORMATION
        return ManifestCompatibilityResult.NON_MATCH

    return ManifestCompatibilityResult.MATCH


def _is_data_compatible(s_data: IntentFilterData, t_data: IntentFilterData) -> ManifestCompatibilityResult:
    """Check if two data elements are compatible."""
    # If partial data prevents deterministic match, return insufficient info
    if (s_data.scheme and not t_data.scheme) or (t_data.scheme and not s_data.scheme):
        return ManifestCompatibilityResult.INSUFFICIENT_INFORMATION
        
    if s_data.scheme and t_data.scheme and s_data.scheme != t_data.scheme:
        return ManifestCompatibilityResult.NON_MATCH

    if (s_data.host and not t_data.host) or (t_data.host and not s_data.host):
        return ManifestCompatibilityResult.INSUFFICIENT_INFORMATION

    if s_data.host and t_data.host and s_data.host != t_data.host:
        return ManifestCompatibilityResult.NON_MATCH

    if s_data.port and t_data.port and s_data.port != t_data.port:
        return ManifestCompatibilityResult.NON_MATCH

    if s_data.mime_type and t_data.mime_type:
        s_mime = s_data.mime_type.lower()
        t_mime = t_data.mime_type.lower()
        if s_mime != t_mime:
            s_parts = s_mime.split('/')
            t_parts = t_mime.split('/')
            if len(s_parts) == 2 and len(t_parts) == 2:
                if s_parts[0] != t_parts[0] and s_parts[0] != '*' and t_parts[0] != '*':
                    return ManifestCompatibilityResult.NON_MATCH
                if s_parts[1] != t_parts[1] and s_parts[1] != '*' and t_parts[1] != '*':
                    return ManifestCompatibilityResult.NON_MATCH
            else:
                return ManifestCompatibilityResult.NON_MATCH

    if s_data.path and t_data.path and s_data.path != t_data.path:
        return ManifestCompatibilityResult.NON_MATCH
        
    if s_data.path_prefix and t_data.path_prefix and not s_data.path_prefix.startswith(t_data.path_prefix) and not t_data.path_prefix.startswith(s_data.path_prefix):
        return ManifestCompatibilityResult.NON_MATCH

    return ManifestCompatibilityResult.MATCH
