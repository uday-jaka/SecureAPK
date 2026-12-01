from fastapi import APIRouter, BackgroundTasks, HTTPException, status
from pydantic import BaseModel
from typing import Dict, Any

from app.services.orchestrator import is_safe_id, job_manager, run_analysis_pipeline
from app.config import UPLOAD_DIR

router = APIRouter(prefix="/api/v1/jobs", tags=["jobs"])

class JobCreateRequest(BaseModel):
    apk_id: str

@router.post("", status_code=status.HTTP_202_ACCEPTED)
async def start_job(request: JobCreateRequest, background_tasks: BackgroundTasks) -> Dict[str, Any]:
    """Start an analysis job for a given APK ID."""
    if not is_safe_id(request.apk_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid APK ID format.",
        )
    apk_path = UPLOAD_DIR / f"{request.apk_id}.apk"
    if not apk_path.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"APK with ID {request.apk_id} not found."
        )
        
    job_id = job_manager.create_job(request.apk_id)
    background_tasks.add_task(run_analysis_pipeline, job_id, request.apk_id)
    
    return {"job_id": job_id, "message": "Analysis job started"}

@router.get("/{job_id}")
async def get_job_status(job_id: str) -> Dict[str, Any]:
    """Get the status of a specific job."""
    job = job_manager.get_job(job_id)
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Job with ID {job_id} not found."
        )
    return job
