import io
import PyPDF2
from app.services.pdf_generator import PDFReportGenerator


def test_pdf_generation_single_regression():
    generator = PDFReportGenerator()
    data = {
        "risk_assessment": {
            "overall_score": 1.5,
            "severity_label": "LOW",
            "factors": [
                {
                    "factor_id": "RF-1",
                    "category": "privacy_risk",
                    "value": 0.5,
                    "contribution": "+0.5",
                    "evidence": "Test",
                    "limitation": "Test",
                }
            ],
        },
        "manifest": {
            "package": "com.adeeteya.digital_calculator",
            "version_name": "1.2.1",
            "version_code": "8",
            "min_sdk": "21",
            "target_sdk": "35",
        },
        "permissions": {
            "permissions": [
                {"name": "android.permission.INTERNET", "protection_level": "normal", "risk": "low"}
            ]
        },
        "components": {
            "activities": [{"component_type": "activity", "name": "MainActivity", "exported": "true"}],
            "services": [],
            "receivers": [{"component_type": "receiver", "name": "MyReceiver", "exported": "unknown"}],
            "providers": [{"component_type": "provider", "name": "MyProvider", "exported": "false"}],
        },
        "sdk_findings": {"findings": []},
        "privacy_findings": {"findings": []},
        "security_findings": {"signals": []},
    }
    pdf_bytes = generator.generate_single_apk_report(data)
    assert isinstance(pdf_bytes, bytes)
    assert len(pdf_bytes) > 100
    assert pdf_bytes.startswith(b"%PDF")

    reader = PyPDF2.PdfReader(io.BytesIO(pdf_bytes))
    assert len(reader.pages) == 2
    text = "\n".join(page.extract_text() for page in reader.pages)

    assert "FINAL DECISION: SAFE TO INSTALL" in text
    assert "1.5/10" in text
    assert "Risk Level: LOW" in text
    assert "com.adeeteya.digital_calculator" in text
    assert "Why Did It Get This Score?" in text
    assert "Quick Privacy & Safety Check" in text
    assert "App & Permission Details" in text
    assert "Permissions Requested (1)" in text
    assert "Allows the app to connect to the internet." in text
    assert "Technical Analysis Breakdown" in text


def test_pdf_generation_multi():
    generator = PDFReportGenerator()
    data = {
        "applications": [{"apk_id": "a1", "package_name": "App1", "risk_score": 1.0, "severity_label": "LOW"}, {"apk_id": "a2", "package_name": "App2", "risk_score": 3.5, "severity_label": "MEDIUM"}],
        "chains": [{"order": 2, "apps": ["App1", "App2"]}],
        "privilege_candidates": [
            {"id": "cand_1", "source_app": "App1", "target_component": "Comp1", "reasoning": "Test"}
        ],
    }
    pdf_bytes = generator.generate_multi_apk_report(data)
    assert isinstance(pdf_bytes, bytes)
    assert len(pdf_bytes) > 100
    assert pdf_bytes.startswith(b"%PDF")
    reader = PyPDF2.PdfReader(io.BytesIO(pdf_bytes))
    text = "\n".join(page.extract_text() for page in reader.pages)
    assert "CROSS-APP VERDICT: CROSS-APP RISK DETECTED" in text
    assert "Key Takeaways" in text
    assert "Technical Cross-App ICC Graph" in text
