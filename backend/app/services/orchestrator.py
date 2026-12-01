import uuid
import json
import re
import shutil
import sqlite3
import threading
from pathlib import Path
from typing import Dict, Any, Optional
from fastapi.encoders import jsonable_encoder
from app.config import UPLOAD_DIR, BASE_DIR, RESULTS_DIR, DATA_DIR
from app.services.extraction import validate_and_extract
from app.services.analyzer import analyse_apk

RESULTS_DIR.mkdir(parents=True, exist_ok=True)
DATA_DIR.mkdir(parents=True, exist_ok=True)

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def is_safe_id(value: str) -> bool:
    return bool(value and _SAFE_ID_RE.match(value))


def _sqlite_db_path() -> Path:
    return DATA_DIR / "secureapk.db"


class JobManager:
    """Thread-safe job manager backed by SQLite with in-memory cache."""

    def __init__(self, db_path: Optional[Path] = None):
        self.jobs: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._db_path = db_path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        path = self._db_path or _sqlite_db_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        return sqlite3.connect(str(path), check_same_thread=False)

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS jobs (
                        job_id TEXT PRIMARY KEY,
                        apk_id TEXT NOT NULL,
                        status TEXT NOT NULL,
                        progress INTEGER NOT NULL,
                        error TEXT
                    )
                    """
                )
                conn.commit()
            finally:
                conn.close()

    def create_job(self, apk_id: str) -> str:
        job_id = uuid.uuid4().hex
        job = {
            "job_id": job_id,
            "apk_id": apk_id,
            "status": "pending",
            "progress": 0,
            "error": None,
        }
        with self._lock:
            self.jobs[job_id] = job
            conn = self._connect()
            try:
                conn.execute(
                    "INSERT INTO jobs (job_id, apk_id, status, progress, error) VALUES (?, ?, ?, ?, ?)",
                    (job_id, apk_id, "pending", 0, None),
                )
                conn.commit()
            finally:
                conn.close()
        return job_id

    def get_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            if job_id in self.jobs:
                return dict(self.jobs[job_id])
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT job_id, apk_id, status, progress, error FROM jobs WHERE job_id = ?",
                    (job_id,),
                ).fetchone()
            finally:
                conn.close()
            if not row:
                return None
            job = {
                "job_id": row[0],
                "apk_id": row[1],
                "status": row[2],
                "progress": row[3],
                "error": row[4],
            }
            self.jobs[job_id] = job
            return dict(job)

    def update_job(self, job_id: str, status: str, progress: int, error: Optional[str] = None):
        with self._lock:
            if job_id in self.jobs:
                self.jobs[job_id]["status"] = status
                self.jobs[job_id]["progress"] = progress
                if error is not None:
                    self.jobs[job_id]["error"] = error
            conn = self._connect()
            try:
                if error is not None:
                    conn.execute(
                        "UPDATE jobs SET status = ?, progress = ?, error = ? WHERE job_id = ?",
                        (status, progress, error, job_id),
                    )
                else:
                    conn.execute(
                        "UPDATE jobs SET status = ?, progress = ? WHERE job_id = ?",
                        (status, progress, job_id),
                    )
                conn.commit()
            finally:
                conn.close()


job_manager = JobManager()

def run_analysis_pipeline(job_id: str, apk_id: str):
    """
    The orchestrator pipeline that runs in the background.
    """
    job_manager.update_job(job_id, status="running", progress=10)
    
    apk_path = UPLOAD_DIR / f"{apk_id}.apk"
    if not apk_path.exists():
        job_manager.update_job(job_id, status="failed", progress=10, error=f"APK {apk_id}.apk not found.")
        return

    # 1. Extraction
    job_manager.update_job(job_id, status="running", progress=20)
    extraction_result = validate_and_extract(apk_path)
    
    if extraction_result.status != "ok" or not extraction_result.extraction_dir:
        job_manager.update_job(job_id, status="failed", progress=20, error=extraction_result.error or "Extraction failed")
        return
        
    try:
        # 2. Analysis
        job_manager.update_job(job_id, status="running", progress=50)
        analysis_result = analyse_apk(extraction_result.extraction_dir)
        if analysis_result.status != "ok":
            job_manager.update_job(
                job_id,
                status="failed",
                progress=50,
                error=analysis_result.error or "Invalid APK: failed to parse AndroidManifest.xml.",
            )
            return
        
        # 3. Save Results
        job_manager.update_job(job_id, status="running", progress=90)
        
        # Convert dataclasses to JSON serializable dict
        result_dict = jsonable_encoder(analysis_result)
        result_path = RESULTS_DIR / f"{apk_id}.json"
        
        with open(result_path, "w") as f:
            json.dump(result_dict, f, indent=2)
            
        job_manager.update_job(job_id, status="completed", progress=100)
    except Exception as e:
        job_manager.update_job(job_id, status="failed", progress=90, error=str(e))
    finally:
        # Cleanup extracted files
        if extraction_result.extraction_dir and extraction_result.extraction_dir.exists():
            shutil.rmtree(extraction_result.extraction_dir, ignore_errors=True)

def get_analysis_result(apk_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve saved analysis result for an APK."""
    if not is_safe_id(apk_id):
        return None
    result_path = RESULTS_DIR / f"{apk_id}.json"
    if not result_path.exists():
        return None
    try:
        with open(result_path, "r") as f:
            return json.load(f)
    except Exception:
        return None
