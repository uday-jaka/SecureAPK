"""
SecureAPK — FastAPI Application Entry Point
Phase 1: Application skeleton with health check and APK upload endpoints.
"""

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pathlib import Path

from app.api.v1.upload import router as upload_router
from app.api.v1.jobs import router as jobs_router
from app.api.v1.apk import router as apk_router
from app.api.v1.multi_apk import router as multi_apk_router
from app.config import APP_DESCRIPTION, APP_TITLE, APP_VERSION, BASE_DIR

app = FastAPI(
    title=APP_TITLE,
    description=APP_DESCRIPTION,
    version=APP_VERSION,
)

# ── Routers ───────────────────────────────────────────────────────────────────
app.include_router(upload_router)
app.include_router(jobs_router)
app.include_router(apk_router)
app.include_router(multi_apk_router)

# ── Endpoints ─────────────────────────────────────────────────────────────────
@app.get("/health", tags=["health"])
def health_check() -> dict:
    """
    Returns a simple liveness response.
    Used to confirm the service is running before any analysis work begins.
    """
    return {"status": "ok", "service": APP_TITLE, "version": APP_VERSION}

# ── Frontend ──────────────────────────────────────────────────────────────────
static_dir = BASE_DIR / "app" / "static"
static_dir.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

@app.get("/")
async def serve_frontend():
    index_file = static_dir / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return {"message": "Frontend not found. Please create static/index.html"}
