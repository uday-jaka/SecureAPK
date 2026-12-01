import pytest
from app.services.orchestrator import job_manager

def test_job_manager_creation():
    job_id = job_manager.create_job("test_apk")
    job = job_manager.get_job(job_id)
    assert job is not None
    assert job["apk_id"] == "test_apk"
    assert job["status"] == "pending"
    assert job["progress"] == 0

def test_job_manager_update():
    job_id = job_manager.create_job("test_apk2")
    job_manager.update_job(job_id, status="running", progress=50)
    job = job_manager.get_job(job_id)
    assert job["status"] == "running"
    assert job["progress"] == 50
