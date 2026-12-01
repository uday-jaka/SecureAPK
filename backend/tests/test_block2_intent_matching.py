from app.services.manifest import ComponentRecord, ComponentType, IntentFilter, IntentFilterData, ExportedStatus
from app.services.intent_matching import check_manifest_compatibility, ManifestCompatibilityResult


def test_no_intent_filters():
    c1 = ComponentRecord("c1", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    c2 = ComponentRecord("c2", ComponentType.ACTIVITY, ExportedStatus.TRUE)
    # They don't have intent filters, but check_manifest_compatibility expects IntentFilters.
    # We test it by passing empty ones.
    assert check_manifest_compatibility(IntentFilter(), IntentFilter()) == ManifestCompatibilityResult.INSUFFICIENT_INFORMATION


def test_action_match():
    f1 = IntentFilter(actions=["ACTION_VIEW"])
    f2 = IntentFilter(actions=["ACTION_VIEW"])
    assert check_manifest_compatibility(f1, f2) == ManifestCompatibilityResult.MATCH


def test_action_mismatch():
    f1 = IntentFilter(actions=["ACTION_VIEW"])
    f2 = IntentFilter(actions=["ACTION_MAIN"])
    assert check_manifest_compatibility(f1, f2) == ManifestCompatibilityResult.NON_MATCH


def test_category_match():
    f1 = IntentFilter(actions=["ACTION_VIEW"], categories=["CATEGORY_DEFAULT", "CATEGORY_BROWSABLE"])
    f2 = IntentFilter(actions=["ACTION_VIEW"], categories=["CATEGORY_BROWSABLE"])
    assert check_manifest_compatibility(f1, f2) == ManifestCompatibilityResult.MATCH


def test_category_mismatch():
    f1 = IntentFilter(actions=["ACTION_VIEW"], categories=["CATEGORY_DEFAULT"])
    f2 = IntentFilter(actions=["ACTION_VIEW"], categories=["CATEGORY_BROWSABLE"])
    assert check_manifest_compatibility(f1, f2) == ManifestCompatibilityResult.NON_MATCH


def test_data_match():
    f1 = IntentFilter(actions=["ACTION_VIEW"], data=[IntentFilterData(scheme="http", host="example.com")])
    f2 = IntentFilter(actions=["ACTION_VIEW"], data=[IntentFilterData(scheme="http", host="example.com")])
    assert check_manifest_compatibility(f1, f2) == ManifestCompatibilityResult.MATCH


def test_data_mismatch():
    f1 = IntentFilter(actions=["ACTION_VIEW"], data=[IntentFilterData(scheme="http", host="example.com")])
    f2 = IntentFilter(actions=["ACTION_VIEW"], data=[IntentFilterData(scheme="https", host="example.com")])
    assert check_manifest_compatibility(f1, f2) == ManifestCompatibilityResult.NON_MATCH


def test_data_insufficient_information():
    f1 = IntentFilter(actions=["ACTION_VIEW"], data=[IntentFilterData(scheme="http")])
    f2 = IntentFilter(actions=["ACTION_VIEW"], data=[IntentFilterData(scheme="http", host="example.com")])
    assert check_manifest_compatibility(f1, f2) == ManifestCompatibilityResult.INSUFFICIENT_INFORMATION


def test_mime_type_match():
    f1 = IntentFilter(actions=["ACTION_VIEW"], data=[IntentFilterData(mime_type="image/*")])
    f2 = IntentFilter(actions=["ACTION_VIEW"], data=[IntentFilterData(mime_type="image/jpeg")])
    assert check_manifest_compatibility(f1, f2) == ManifestCompatibilityResult.MATCH


def test_mime_type_mismatch():
    f1 = IntentFilter(actions=["ACTION_VIEW"], data=[IntentFilterData(mime_type="image/*")])
    f2 = IntentFilter(actions=["ACTION_VIEW"], data=[IntentFilterData(mime_type="video/*")])
    assert check_manifest_compatibility(f1, f2) == ManifestCompatibilityResult.NON_MATCH
