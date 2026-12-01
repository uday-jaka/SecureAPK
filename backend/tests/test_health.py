"""
Tests for GET /health endpoint.
Phase 1: Confirm the service starts and the health check responds correctly.
"""

import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_returns_200():
    """Health endpoint must respond with HTTP 200."""
    response = client.get("/health")
    assert response.status_code == 200


def test_health_response_structure():
    """Health response must contain status, service, and version keys."""
    response = client.get("/health")
    body = response.json()
    assert "status" in body
    assert "service" in body
    assert "version" in body


def test_health_status_is_ok():
    """Health response must report status == 'ok'."""
    response = client.get("/health")
    assert response.json()["status"] == "ok"


def test_health_service_name():
    """Health response must identify the service as SecureAPK."""
    response = client.get("/health")
    assert response.json()["service"] == "SecureAPK"


def test_health_content_type_is_json():
    """Health endpoint must return JSON content."""
    response = client.get("/health")
    assert "application/json" in response.headers["content-type"]
