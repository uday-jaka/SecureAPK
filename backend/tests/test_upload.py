"""
Tests for POST /api/v1/upload endpoint.
Phase 1, Task 2: Secure APK upload with chunked streaming.

Coverage:
- Valid .apk upload succeeds (HTTP 201, UUID filename, correct size).
- Non-.apk extension is rejected (HTTP 400).
- Oversized upload is rejected mid-stream (HTTP 413) with no .tmp or .apk left.
- Empty file is rejected (HTTP 400).
- Missing file field is rejected (HTTP 422).
- Server-side filename is UUID-based, not the original filename.
- Uploaded file is stored inside UPLOAD_DIR.

Oversized-upload tests call the route coroutine directly with a lightweight
fake UploadFile that streams 1 MB chunks until it crosses MAX_APK_SIZE_BYTES.
No 200 MB bytes object is ever allocated.
"""

import io

import pytest
from fastapi.testclient import TestClient

from app.api.v1.upload import upload_apk
from app.config import MAX_APK_SIZE_BYTES, UPLOAD_DIR
from app.main import app

client = TestClient(app)

# ── Helpers ───────────────────────────────────────────────────────────────────

def _make_apk_bytes(size: int = 1024) -> bytes:
    """Return a small fake APK payload (ZIP magic header + padding)."""
    return b"\x50\x4b\x03\x04" + b"\x00" * (size - 4)


def _upload(filename: str, content: bytes):
    """POST to /api/v1/upload via the HTTP test client."""
    return client.post(
        "/api/v1/upload",
        files={"file": (filename, io.BytesIO(content), "application/octet-stream")},
    )


# ── Lightweight fake UploadFile for oversized tests ───────────────────────────

class _FakeOversizedUploadFile:
    """
    Fake UploadFile-like object whose async read() streams 1 MB chunks until
    the cumulative total just exceeds MAX_APK_SIZE_BYTES — without ever
    constructing a 200 MB bytes object.

    Stream plan:
      - Each call returns min(chunk_size, _CHUNK) bytes where _CHUNK = 1 MB.
      - After enough chunks to reach exactly MAX_APK_SIZE_BYTES total, the
        *next* call returns a single extra byte (total = MAX + 1 → triggers 413).
      - The call after that returns b"" (end-of-stream sentinel, never reached
        because the route raises HTTPException on the previous chunk).
    """

    _CHUNK = 1 * 1024 * 1024  # 1 MB per read, matching production _CHUNK_SIZE

    def __init__(self, filename: str = "big.apk") -> None:
        self.filename = filename
        self._sent = 0

    async def read(self, size: int = -1) -> bytes:
        remaining_to_limit = MAX_APK_SIZE_BYTES - self._sent

        if remaining_to_limit > 0:
            # Still below the limit — return up to 1 MB (or whatever's left
            # to reach exactly MAX_APK_SIZE_BYTES).
            chunk_size = min(self._CHUNK, remaining_to_limit)
            self._sent += chunk_size
            return b"\x00" * chunk_size

        if self._sent == MAX_APK_SIZE_BYTES:
            # Exactly at the limit — return the one extra byte that trips 413.
            self._sent += 1
            return b"\x00"

        # Past the limit (sentinel — the route should have raised before here).
        return b""


# ── Valid upload ──────────────────────────────────────────────────────────────

def test_valid_apk_returns_201():
    """A well-formed .apk upload must return HTTP 201."""
    response = _upload("sample.apk", _make_apk_bytes(2048))
    assert response.status_code == 201


def test_valid_apk_response_structure():
    """Successful upload response must contain required keys."""
    response = _upload("sample.apk", _make_apk_bytes(2048))
    body = response.json()
    assert "filename" in body
    assert "original_filename" in body
    assert "size_bytes" in body
    assert "message" in body


def test_valid_apk_reports_correct_size():
    """size_bytes in the response must match the actual content length."""
    content = _make_apk_bytes(4096)
    response = _upload("sample.apk", content)
    assert response.json()["size_bytes"] == len(content)


# ── UUID filename ─────────────────────────────────────────────────────────────

def test_server_filename_is_not_original():
    """The returned filename must NOT equal the original filename."""
    response = _upload("my_app.apk", _make_apk_bytes(1024))
    assert response.json()["filename"] != "my_app.apk"


def test_server_filename_has_apk_extension():
    """The server-assigned filename must end with .apk."""
    response = _upload("my_app.apk", _make_apk_bytes(1024))
    assert response.json()["filename"].endswith(".apk")


def test_server_filename_is_uuid_length():
    """Server filename must be 32 hex chars + '.apk' = 36 characters total."""
    response = _upload("my_app.apk", _make_apk_bytes(1024))
    assert len(response.json()["filename"]) == 36


def test_original_filename_echoed_in_response():
    """The original filename must be returned in the response for UI reference."""
    response = _upload("my_app.apk", _make_apk_bytes(1024))
    assert response.json()["original_filename"] == "my_app.apk"


# ── Storage ───────────────────────────────────────────────────────────────────

def test_uploaded_file_stored_in_upload_dir():
    """The stored .apk must exist inside UPLOAD_DIR after a successful upload."""
    response = _upload("sample.apk", _make_apk_bytes(1024))
    server_filename = response.json()["filename"]
    stored_path = UPLOAD_DIR / server_filename
    try:
        assert stored_path.exists(), f"Expected file not found: {stored_path}"
    finally:
        stored_path.unlink(missing_ok=True)


# ── Extension rejection ───────────────────────────────────────────────────────

def test_non_apk_extension_rejected_400():
    """A file with a non-.apk extension must return HTTP 400."""
    response = _upload("malware.zip", _make_apk_bytes(1024))
    assert response.status_code == 400


def test_non_apk_extension_error_mentions_apk():
    """The 400 error detail for a wrong extension must mention 'apk'."""
    response = _upload("malware.exe", _make_apk_bytes(1024))
    assert "apk" in response.json()["detail"].lower()


# ── Oversized upload (lightweight fake — no large allocation) ─────────────────
#
# The route coroutine is called directly (not via HTTP) so that we can inject
# _FakeOversizedUploadFile.  This exercises the real streaming + size-check
# code path without allocating a 200 MB bytes object anywhere in the test.

@pytest.mark.anyio
async def test_oversized_upload_returns_413():
    """
    Streaming a payload that exceeds MAX_APK_SIZE_BYTES must raise HTTP 413.
    The fake UploadFile yields 1 MB chunks; the extra byte triggers rejection.
    """
    from fastapi import HTTPException

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    fake = _FakeOversizedUploadFile("big.apk")

    with pytest.raises(HTTPException) as exc_info:
        await upload_apk(file=fake)

    assert exc_info.value.status_code == 413


@pytest.mark.anyio
async def test_oversized_upload_leaves_no_tmp_file():
    """
    After a size-limit rejection, no .tmp file must remain in UPLOAD_DIR.
    Verifies the cleanup branch inside the streaming loop.
    """
    from fastapi import HTTPException

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    before_tmp = {p for p in UPLOAD_DIR.iterdir() if p.suffix == ".tmp"}

    fake = _FakeOversizedUploadFile("big.apk")
    with pytest.raises(HTTPException):
        await upload_apk(file=fake)

    after_tmp = {p for p in UPLOAD_DIR.iterdir() if p.suffix == ".tmp"}
    new_tmp = after_tmp - before_tmp
    assert len(new_tmp) == 0, f"Leftover .tmp files: {[f.name for f in new_tmp]}"


@pytest.mark.anyio
async def test_oversized_upload_leaves_no_apk_file():
    """
    After a size-limit rejection, no final .apk file must appear in UPLOAD_DIR.
    """
    from fastapi import HTTPException

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    before_apk = {p for p in UPLOAD_DIR.iterdir() if p.suffix == ".apk"}

    fake = _FakeOversizedUploadFile("big.apk")
    with pytest.raises(HTTPException):
        await upload_apk(file=fake)

    after_apk = {p for p in UPLOAD_DIR.iterdir() if p.suffix == ".apk"}
    new_apk = after_apk - before_apk
    assert len(new_apk) == 0, f"Unexpected .apk files: {[f.name for f in new_apk]}"


# ── Empty and missing file ────────────────────────────────────────────────────

def test_empty_file_rejected_400():
    """An empty .apk upload must return HTTP 400."""
    response = _upload("empty.apk", b"")
    assert response.status_code == 400


def test_missing_file_field_rejected_422():
    """
    A POST with no file field at all must return HTTP 422 (Unprocessable Entity).
    FastAPI enforces this automatically for missing required UploadFile fields.
    """
    response = client.post("/api/v1/upload")
    assert response.status_code == 422
