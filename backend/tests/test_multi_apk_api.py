from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_multi_apk_no_apks():
    response = client.post("/api/v1/research/multi-apk", json={"apk_ids": []})
    assert response.status_code == 400

def test_multi_apk_not_found():
    response = client.post("/api/v1/research/multi-apk", json={"apk_ids": ["does_not_exist"]})
    assert response.status_code == 404
