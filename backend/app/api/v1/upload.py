"""
SecureAPK — APK Upload Endpoint
Phase 1, Task 2: Secure file upload with chunked streaming and validation.

Security decisions:
- The original filename is NEVER used for filesystem operations.
- A UUID-based temporary filename is created before writing begins.
- The file is read in bounded chunks; the whole upload is never held in memory.
- If the size limit is exceeded at any chunk boundary, the temp file is deleted
  and HTTP 413 is returned before the final rename.
- Only after the complete upload passes all checks is the temp file renamed to
  the final UUID .apk filename.
- If the rename itself fails, the temp file is deleted and HTTP 500 is returned.
- The APK is stored as-is; no execution, installation, or analysis occurs here.
"""

import time
import uuid
from pathlib import Path

from fastapi import APIRouter, HTTPException, UploadFile, status
from fastapi.responses import JSONResponse

from app.config import MAX_APK_SIZE_BYTES, UPLOAD_DIR

router = APIRouter(prefix="/api/v1", tags=["upload"])

_ALLOWED_EXTENSION: str = ".apk"
_CHUNK_SIZE: int = 1 * 1024 * 1024  # 1 MB per read
_MAX_UPLOAD_AGE_SECONDS: int = 24 * 3600


def _prune_old_uploads() -> None:
    """Remove stale uploaded APKs older than 24h to protect ephemeral hosting disk."""
    cutoff = time.time() - _MAX_UPLOAD_AGE_SECONDS
    try:
        for item in UPLOAD_DIR.iterdir():
            if item.is_file() and item.stat().st_mtime < cutoff:
                item.unlink(missing_ok=True)
    except OSError:
        pass


def _ensure_upload_dir() -> None:
    """Create the upload directory if it does not already exist."""
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    _prune_old_uploads()


def _validate_extension(filename: str | None) -> None:
    """
    Reject the upload if the original filename does not end with .apk.
    Used only for extension validation — never for storage paths.
    """
    if not filename or Path(filename).suffix.lower() != _ALLOWED_EXTENSION:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid file type. Only .apk files are accepted.",
        )


def _new_uuid_name(suffix: str = _ALLOWED_EXTENSION) -> str:
    """Return a fresh UUID-based filename with the given suffix."""
    return f"{uuid.uuid4().hex}{suffix}"


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_apk(file: UploadFile) -> JSONResponse:
    """
    Accept and store a single Android APK file using chunked streaming.

    Validations performed (in order):
    1. File and filename must be present.
    2. Filename extension must be .apk.
    3. Streamed content must not exceed MAX_APK_SIZE_BYTES (checked per chunk).
    4. Streamed content must not be empty.

    On success returns the server-assigned filename and size.
    The APK is not processed in any way after storage.
    """
    # ── 1. Presence check ────────────────────────────────────────────────────
    if file is None or not file.filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No file was provided.",
        )

    # ── 2. Extension validation ───────────────────────────────────────────────
    _validate_extension(file.filename)

    # ── 3. Stream to a temporary file, enforcing the size limit per chunk ─────
    _ensure_upload_dir()

    tmp_path: Path = UPLOAD_DIR / _new_uuid_name(suffix=".tmp")
    total_bytes: int = 0

    try:
        with tmp_path.open("wb") as tmp_file:
            while True:
                chunk: bytes = await file.read(_CHUNK_SIZE)
                if not chunk:
                    break

                total_bytes += len(chunk)

                if total_bytes > MAX_APK_SIZE_BYTES:
                    # Exceeded limit mid-stream — discard and reject.
                    tmp_file.close()
                    tmp_path.unlink(missing_ok=True)
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail=(
                            f"File exceeds the maximum allowed size of "
                            f"{MAX_APK_SIZE_BYTES // (1024 * 1024)} MB."
                        ),
                    )

                tmp_file.write(chunk)

    except HTTPException:
        # Re-raise HTTP exceptions directly (size limit already handled above).
        raise
    except Exception as exc:
        # Any unexpected I/O error — clean up temp file and surface a 500.
        tmp_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to save uploaded file.",
        ) from exc

    # ── 4. Empty-file check ───────────────────────────────────────────────────
    if total_bytes == 0:
        tmp_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )

    # ── 5. Promote temp file to final UUID .apk filename ─────────────────────
    final_filename: str = _new_uuid_name()
    final_path: Path = UPLOAD_DIR / final_filename
    try:
        tmp_path.rename(final_path)
    except Exception as exc:
        tmp_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to finalize uploaded file.",
        ) from exc

    return JSONResponse(
        status_code=status.HTTP_201_CREATED,
        content={
            "message": "APK uploaded successfully.",
            "filename": final_filename,           # UUID-based, safe for storage
            "original_filename": file.filename,   # Returned for UI reference only
            "size_bytes": total_bytes,
        },
    )
