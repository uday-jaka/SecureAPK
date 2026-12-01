import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_frontend_serving():
    response = client.get("/")
    assert response.status_code == 200
    assert "SecureAPK — Android APK Security Analyzer" in response.text

def test_static_files():
    response = client.get("/static/css/style.css")
    assert response.status_code == 200
    assert "var(--bg-page)" in response.text

def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
