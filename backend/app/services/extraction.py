"""
SecureAPK — APK Structure Validation and Safe Extraction Service
Phase 1, Task 3.

Public interface
----------------
    result = validate_and_extract(apk_path)

    result.status        — "ok" | "invalid_zip" | "too_many_files"
                           | "too_large" | "unsafe_path" | "extraction_failed"
    result.extraction_dir — Path to the per-analysis directory (or None on failure)
    result.file_count     — number of ZIP entries inspected
    result.total_size     — total uncompressed bytes across all entries
    result.error          — human-readable reason string (or None on success)

Security guarantees
-------------------
* Never executes or installs the APK.
* Validates ZIP magic bytes before opening with zipfile.
* Inspects all entries before extracting a single byte (pre-flight check).
* Rejects any entry whose resolved path would escape the extraction directory
  (Zip Slip prevention).
* Explicitly rejects any entry name containing a '..' component (split on both
  '/' and '\' because ZIP entry names are untrusted).
* Rejects absolute paths (names starting with '/' or '\').
* Enforces MAX_EXTRACTED_FILES and MAX_EXTRACTED_SIZE_BYTES limits.
* Extracts entries one at a time using open()/read() rather than extractall().
* Cleans up the extraction directory on any failure.
* validate_and_extract() always returns ExtractionResult — never raises.
"""

import shutil
import uuid
import zipfile
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Optional, Tuple

from app.config import EXTRACTED_DIR, MAX_EXTRACTED_FILES, MAX_EXTRACTED_SIZE_BYTES

# ── ZIP magic bytes (local file header signature) ─────────────────────────────
_ZIP_MAGIC: bytes = b"\x50\x4b\x03\x04"

# Read/write chunk size used when copying individual ZIP entries to disk.
_COPY_CHUNK: int = 256 * 1024  # 256 KB


# ── Pre-flight rejection types ────────────────────────────────────────────────

class _RejectionKind(str, Enum):
    """Explicit typed enumeration of pre-flight failure reasons.

    Using an enum ensures the status string in ExtractionResult is determined
    by control flow — never by inspecting human-readable message text.
    """
    TOO_MANY_FILES = "too_many_files"
    TOO_LARGE      = "too_large"
    UNSAFE_PATH    = "unsafe_path"


# ── Result dataclass ──────────────────────────────────────────────────────────

@dataclass
class ExtractionResult:
    """
    Structured result returned by validate_and_extract().
    All fields are safe to serialise directly to JSON.
    """
    status: str                           # see module docstring for values
    extraction_dir: Optional[Path] = None
    file_count: int = 0
    total_size: int = 0                   # total uncompressed bytes
    error: Optional[str] = None


# ── Internal helpers ──────────────────────────────────────────────────────────

def _has_zip_magic(apk_path: Path) -> bool:
    """Return True if the first four bytes of the file are a ZIP local header."""
    try:
        with apk_path.open("rb") as fh:
            return fh.read(4) == _ZIP_MAGIC
    except OSError:
        return False


def _is_safe_entry(entry_name: str, extraction_root: Path) -> bool:
    """
    Return True only when *entry_name* is safe to extract into *extraction_root*.

    An entry is rejected if ANY of the following hold:

    1. The name starts with '/' or '\\'  — absolute path.
    2. Any path component, when the name is split on both '/' and '\\', equals
       '..'  — explicit dot-dot check on untrusted separators.
    3. The fully resolved destination path does not remain inside
       extraction_root  — catches encoded or multi-hop traversal.
    """
    # ── 1. Absolute path ──────────────────────────────────────────────────────
    if entry_name.startswith("/") or entry_name.startswith("\\"):
        return False

    # ── 2. Explicit '..' component check (split on both separators) ───────────
    # ZIP entry names use '/' per spec but real-world APKs may contain '\\'.
    # Replace '\\' with '/' before splitting so both are handled uniformly.
    normalised = entry_name.replace("\\", "/")
    if ".." in normalised.split("/"):
        return False

    # ── 3. Resolved-path containment check ───────────────────────────────────
    candidate: Path = (extraction_root / entry_name).resolve()
    try:
        candidate.relative_to(extraction_root.resolve())
        return True
    except ValueError:
        return False


def _pre_flight(
    zf: zipfile.ZipFile,
    extraction_root: Path,
) -> Optional[Tuple[_RejectionKind, str]]:
    """
    Inspect every ZIP entry *before* writing anything to disk.

    Returns None when all checks pass, or a ``(kind, message)`` tuple where
    *kind* is a _RejectionKind that maps directly to ExtractionResult.status —
    independent of message wording.
    """
    entries = zf.infolist()

    if len(entries) > MAX_EXTRACTED_FILES:
        return (
            _RejectionKind.TOO_MANY_FILES,
            f"Archive contains {len(entries)} entries, "
            f"exceeding the limit of {MAX_EXTRACTED_FILES}.",
        )

    total_uncompressed = 0
    for info in entries:
        # ── path safety ───────────────────────────────────────────────────────
        if not _is_safe_entry(info.filename, extraction_root):
            return (
                _RejectionKind.UNSAFE_PATH,
                f"Unsafe ZIP entry path detected: '{info.filename}'",
            )

        # ── size accumulation ─────────────────────────────────────────────────
        total_uncompressed += info.file_size
        if total_uncompressed > MAX_EXTRACTED_SIZE_BYTES:
            return (
                _RejectionKind.TOO_LARGE,
                f"Archive uncompressed size exceeds the limit of "
                f"{MAX_EXTRACTED_SIZE_BYTES // (1024 * 1024)} MB.",
            )

    return None  # all clear


def _extract_entries(zf: zipfile.ZipFile, extraction_root: Path) -> None:
    """
    Extract every entry from *zf* into *extraction_root* using explicit
    open()/read() rather than extractall(), writing in _COPY_CHUNK increments.

    Raises OSError on any I/O failure.
    """
    for info in zf.infolist():
        dest: Path = extraction_root / info.filename

        if info.filename.endswith("/"):
            dest.mkdir(parents=True, exist_ok=True)
            continue

        dest.parent.mkdir(parents=True, exist_ok=True)

        with zf.open(info) as src, dest.open("wb") as dst:
            while True:
                chunk = src.read(_COPY_CHUNK)
                if not chunk:
                    break
                dst.write(chunk)


# ── Public API ────────────────────────────────────────────────────────────────

def validate_and_extract(apk_path: Path) -> ExtractionResult:
    """
    Validate *apk_path* as a well-formed ZIP/APK container and, if valid,
    safely extract its contents into a fresh per-analysis subdirectory of
    EXTRACTED_DIR.

    Parameters
    ----------
    apk_path : Path
        Absolute path to the stored APK file (already saved by the upload layer).

    Returns
    -------
    ExtractionResult
        Always returns a result — never raises.  Check ``result.status``.
    """
    # ── 1. Magic-byte check ───────────────────────────────────────────────────
    if not _has_zip_magic(apk_path):
        return ExtractionResult(
            status="invalid_zip",
            error="File does not begin with a valid ZIP signature.",
        )

    # ── 2. zipfile openability check ─────────────────────────────────────────
    try:
        zf_handle = zipfile.ZipFile(apk_path, "r")
    except zipfile.BadZipFile as exc:
        return ExtractionResult(
            status="invalid_zip",
            error=f"File is not a valid ZIP archive: {exc}",
        )
    except OSError as exc:
        return ExtractionResult(
            status="extraction_failed",
            error=f"Could not open APK file: {exc}",
        )

    # ── 3. Create per-analysis extraction directory ───────────────────────────
    # Both mkdir calls are inside a try/except so that filesystem errors are
    # caught and returned as ExtractionResult rather than propagated as
    # unhandled exceptions — honouring the "always returns" contract.
    extraction_dir: Optional[Path] = None
    try:
        EXTRACTED_DIR.mkdir(parents=True, exist_ok=True)
        extraction_dir = EXTRACTED_DIR / uuid.uuid4().hex
        extraction_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        if extraction_dir is not None:
            shutil.rmtree(extraction_dir, ignore_errors=True)
        zf_handle.close()
        return ExtractionResult(
            status="extraction_failed",
            error=f"Could not create extraction directory: {exc}",
        )

    # ── 4 & 5. Pre-flight + extraction (cleanup on any failure) ──────────────
    try:
        with zf_handle as zf:
            entries            = zf.infolist()
            entry_count        = len(entries)
            total_uncompressed = sum(i.file_size for i in entries)

            # Pre-flight: path safety + resource limits
            rejection = _pre_flight(zf, extraction_dir)
            if rejection is not None:
                kind, message = rejection
                shutil.rmtree(extraction_dir, ignore_errors=True)
                return ExtractionResult(
                    status=kind.value,   # enum value — never derived from message text
                    file_count=entry_count,
                    total_size=total_uncompressed,
                    error=message,
                )

            # Safe extraction
            _extract_entries(zf, extraction_dir)

    except zipfile.BadZipFile as exc:
        shutil.rmtree(extraction_dir, ignore_errors=True)
        return ExtractionResult(
            status="invalid_zip",
            error=f"ZIP read error during extraction: {exc}",
        )
    except Exception as exc:  # noqa: BLE001
        shutil.rmtree(extraction_dir, ignore_errors=True)
        return ExtractionResult(
            status="extraction_failed",
            error=f"Unexpected error during extraction: {exc}",
        )

    return ExtractionResult(
        status="ok",
        extraction_dir=extraction_dir,
        file_count=entry_count,
        total_size=total_uncompressed,
    )
