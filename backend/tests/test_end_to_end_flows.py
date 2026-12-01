import io
import json
import zipfile
from pathlib import Path

import PyPDF2
import pytest

from app.api.v1.apk import get_full_analysis, get_report
from app.api.v1.jobs import JobCreateRequest, get_job_status
from app.api.v1.multi_apk import (
    MULTI_APK_RESULTS_CACHE,
    MultiApkRequest,
    _serialize_multi_apk_result,
    analyze_multi_apks,
    get_multi_report,
    get_multi_report_data,
)
from app.main import app, health_check
from app.services.analyzer import AnalysisResult, analyse_apk
from app.services.icc_code_analysis import (
    CodeLevelICCEvidence,
    ICCCodeAnalysisResult,
    TargetResolution,
)
from app.services.manifest import ComponentRecord, ComponentType, ExportedStatus
from app.services.multi_apk_analyzer import analyze_multiple_apks
from app.services.orchestrator import JobManager, run_analysis_pipeline
from app.services.pdf_generator import PDFReportGenerator
from tests.test_block2_icc_graph import create_mock_analysis


def _make_apk_zip(path: Path, manifest_xml: str) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest_xml.encode("utf-8"))


def test_job_manager_sqlite_persistence(tmp_path):
    db_file = tmp_path / "jobs.db"
    jm1 = JobManager(db_path=db_file)
    job_id = jm1.create_job("apk_123")
    jm1.update_job(job_id, status="completed", progress=100)

    # New JobManager instance reading from the same SQLite DB
    jm2 = JobManager(db_path=db_file)
    loaded = jm2.get_job(job_id)
    assert loaded is not None
    assert loaded["apk_id"] == "apk_123"
    assert loaded["status"] == "completed"
    assert loaded["progress"] == 100


def test_single_apk_pipeline_and_pdf(tmp_path, monkeypatch):
    uploads = tmp_path / "uploads"
    extracted = tmp_path / "extracted"
    results = tmp_path / "results"
    uploads.mkdir()
    extracted.mkdir()
    results.mkdir()

    monkeypatch.setattr("app.services.orchestrator.UPLOAD_DIR", uploads)
    monkeypatch.setattr("app.services.orchestrator.RESULTS_DIR", results)
    monkeypatch.setattr("app.services.extraction.EXTRACTED_DIR", extracted)

    manifest = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.single"
    android:versionCode="4"
    android:versionName="2.0.1">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="34" />
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
    <uses-permission android:name="android.permission.INTERNET" />
    <application>
        <activity android:name="com.example.single.MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>"""
    apk_id = "single_test_id"
    _make_apk_zip(uploads / f"{apk_id}.apk", manifest)

    jm = JobManager(db_path=tmp_path / "jobs.db")
    monkeypatch.setattr("app.services.orchestrator.job_manager", jm)

    job_id = jm.create_job(apk_id)
    run_analysis_pipeline(job_id, apk_id)

    job = jm.get_job(job_id)
    assert job is not None
    assert job["status"] == "completed"
    assert job["progress"] == 100

    result_file = results / f"{apk_id}.json"
    assert result_file.exists()
    data = json.loads(result_file.read_text(encoding="utf-8"))
    assert data["manifest"]["package"] == "com.example.single"
    assert data["code_icc"]["status"] == "no_dex"
    assert data["risk_assessment"]["overall_score"] > 0

    pdf_bytes = PDFReportGenerator().generate_single_apk_report(data)
    assert pdf_bytes.startswith(b"%PDF")
    reader = PyPDF2.PdfReader(io.BytesIO(pdf_bytes))
    assert len(reader.pages) == 2
    full_text = "\n".join(p.extract_text() for p in reader.pages)
    assert "com.example.single" in full_text
    assert "/10" in full_text
    assert "FINAL DECISION:" in full_text
    assert "ACCESS_FINE_LOCATION" in full_text


def test_multi_apk_serialization_and_pdf(tmp_path, monkeypatch):
    uploads = tmp_path / "uploads"
    extracted = tmp_path / "extracted"
    reports = tmp_path / "reports"
    uploads.mkdir()
    extracted.mkdir()
    reports.mkdir()

    monkeypatch.setattr("app.api.v1.multi_apk.UPLOAD_DIR", uploads)
    monkeypatch.setattr("app.api.v1.multi_apk.REPORTS_DIR", reports)
    monkeypatch.setattr("app.services.extraction.EXTRACTED_DIR", extracted)
    MULTI_APK_RESULTS_CACHE.clear()

    manifest_a = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.caller">
    <application>
        <activity android:name="com.example.caller.CallerActivity" android:exported="true" />
    </application>
</manifest>"""
    manifest_b = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.target">
    <uses-permission android:name="android.permission.CAMERA" />
    <application>
        <service android:name="com.example.target.PrivilegedService" android:exported="true">
            <intent-filter>
                <action android:name="com.example.ACTION_DO_WORK" />
            </intent-filter>
        </service>
    </application>
</manifest>"""

    _make_apk_zip(uploads / "apk_a.apk", manifest_a)
    _make_apk_zip(uploads / "apk_b.apk", manifest_b)

    res_dict = analyze_multi_apks(MultiApkRequest(apk_ids=["apk_a", "apk_b"]))
    assert res_dict["status"] == "completed"
    assert len(res_dict["applications"]) == 2
    assert res_dict["applications"][1]["risk_score"] != "N/A"
    assert isinstance(res_dict["graph"]["nodes"], list)
    assert res_dict["graph"]["nodes_count"] == 2
    assert "report_id" in res_dict

    report_id = res_dict["report_id"]
    # Clear in-memory cache to verify disk persistence fallback works
    MULTI_APK_RESULTS_CACHE.clear()
    fetched = get_multi_report_data(report_id)
    assert fetched["report_id"] == report_id

    pdf_resp = get_multi_report(report_id)
    assert pdf_resp.status_code == 200
    assert pdf_resp.body.startswith(b"%PDF")


def test_multi_apk_cross_app_edge_serialization():
    a1 = create_mock_analysis(
        "app1",
        [],
        [ComponentRecord("comp1", ComponentType.ACTIVITY, ExportedStatus.TRUE)],
    )
    a2 = create_mock_analysis(
        "app2",
        ["android.permission.CAMERA"],
        [ComponentRecord("comp2", ComponentType.ACTIVITY, ExportedStatus.TRUE)],
    )
    ev = CodeLevelICCEvidence(
        evidence_id="EV-1",
        source_class="Lcom/app1/comp1;",
        source_method="onCreate",
        dex_file="classes.dex",
        source_package="app1",
        source_component="comp1",
        operation="startActivity",
        target_resolution=TargetResolution.EXPLICIT_COMPONENT,
        target_package="app2",
        target_component="comp2",
    )
    multi = analyze_multiple_apks([a1, a2], {"app1": ICCCodeAnalysisResult(status="ok", evidence=[ev])})
    payload = _serialize_multi_apk_result(
        [
            {"apk_id": "id1", "package_name": "app1", "risk_score": 1.0, "severity_label": "LOW"},
            {"apk_id": "id2", "package_name": "app2", "risk_score": 2.0, "severity_label": "MEDIUM"},
        ],
        multi,
    )

    assert payload["graph"]["edges_count"] == 1
    assert payload["graph"]["cross_app_edges_count"] == 1
    assert payload["graph"]["edges"][0]["source"] == "app1/comp1"
    assert payload["graph"]["edges"][0]["target"] == "app2/comp2"
    assert len(payload["chains"]) == 1
    assert payload["chains"][0]["packages"] == ["app1", "app2"]
    assert len(payload["privilege_candidates"]) == 1
    assert payload["privilege_candidates"][0]["candidate_id"] == "CAND-1"

    pdf_bytes = PDFReportGenerator().generate_multi_apk_report(payload)
    assert pdf_bytes.startswith(b"%PDF")
    reader = PyPDF2.PdfReader(io.BytesIO(pdf_bytes))
    full_text = "\n".join(p.extract_text() for p in reader.pages)
    assert "CAND-1" in full_text
    assert "android.permission.CAMERA" in full_text


def test_routes_and_frontend_assets():
    assert health_check()["status"] == "ok"

    static_dir = Path(__file__).resolve().parent.parent / "app" / "static"
    index_html = (static_dir / "index.html").read_text(encoding="utf-8")
    app_js = (static_dir / "js" / "app.js").read_text(encoding="utf-8")
    assert "SecureAPK — Android APK Security Analyzer" in index_html
    assert "btn-new-analysis" in index_html
    assert "renderSingleDashboard" in app_js
    assert "renderMultiDashboard" in app_js

    route_paths = {route.path for route in app.routes}
    assert "/health" in route_paths
    assert "/api/v1/upload" in route_paths
    assert "/api/v1/jobs" in route_paths
    assert "/api/v1/apk/{apk_id}" in route_paths
    assert "/api/v1/apk/{apk_id}/report" in route_paths
    assert "/api/v1/research/multi-apk" in route_paths
    assert "/api/v1/research/multi-apk/{report_id}/report" in route_paths
    assert "status-actions" in index_html


def test_invalid_apk_id_and_broken_manifest_rejected(tmp_path, monkeypatch):
    from fastapi import HTTPException
    from app.services.orchestrator import get_analysis_result, is_safe_id

    assert is_safe_id("abc123_-")
    assert not is_safe_id("../secret")
    assert not is_safe_id("a/b")
    assert get_analysis_result("../secret") is None

    uploads = tmp_path / "uploads"
    extracted = tmp_path / "extracted"
    results = tmp_path / "results"
    uploads.mkdir()
    extracted.mkdir()
    results.mkdir()

    monkeypatch.setattr("app.services.orchestrator.UPLOAD_DIR", uploads)
    monkeypatch.setattr("app.services.orchestrator.RESULTS_DIR", results)
    monkeypatch.setattr("app.services.extraction.EXTRACTED_DIR", extracted)
    monkeypatch.setattr("app.api.v1.multi_apk.UPLOAD_DIR", uploads)

    # Valid ZIP without AndroidManifest.xml
    broken_apk = uploads / "broken_id.apk"
    with zipfile.ZipFile(broken_apk, "w") as zf:
        zf.writestr("classes.dex", b"not_a_manifest")

    jm = JobManager(db_path=tmp_path / "jobs.db")
    monkeypatch.setattr("app.services.orchestrator.job_manager", jm)
    job_id = jm.create_job("broken_id")
    run_analysis_pipeline(job_id, "broken_id")
    job = jm.get_job(job_id)
    assert job is not None
    assert job["status"] == "failed"
    assert not (results / "broken_id.json").exists()

    with pytest.raises(HTTPException) as exc:
        analyze_multi_apks(MultiApkRequest(apk_ids=["../evil"]))
    assert exc.value.status_code == 400

    # Duplicate package name rejection in multi-APK
    manifest_same = '<?xml version="1.0" encoding="utf-8"?><manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.same.pkg"><application /></manifest>'
    _make_apk_zip(uploads / "dup1.apk", manifest_same)
    _make_apk_zip(uploads / "dup2.apk", manifest_same)
    with pytest.raises(HTTPException) as exc_dup:
        analyze_multi_apks(MultiApkRequest(apk_ids=["dup1", "dup2"]))
    assert exc_dup.value.status_code == 400
