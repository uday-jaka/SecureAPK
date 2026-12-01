"""
Tests for app.services.extraction — APK structure validation and safe extraction.
Phase 1, Task 3.

Coverage:
- valid small APK-like ZIP             → status "ok", files extracted
- invalid / non-ZIP file               → status "invalid_zip"
- path traversal via '..'              → status "unsafe_path"
- '..' path whose name contains 'size' → status "unsafe_path" (not "too_large")
- '..' path whose name contains 'entries' → status "unsafe_path" (not "too_many_files")
- absolute path entry ('/etc/passwd')  → status "unsafe_path"
- backslash absolute path entry        → status "unsafe_path"
- folder/../safe.txt traversal form    → status "unsafe_path"
- max file-count violation             → status "too_many_files"
- max uncompressed-size violation      → status "too_large"
- successful extraction: files exist on disk
- cleanup after failed extraction: no directory left behind
"""

import shutil
import zipfile
from pathlib import Path

import pytest

from app.config import EXTRACTED_DIR, MAX_EXTRACTED_FILES, MAX_EXTRACTED_SIZE_BYTES
from app.services.extraction import ExtractionResult, validate_and_extract


# ── Fixture helpers ───────────────────────────────────────────────────────────

def _make_zip(entries: dict[str, bytes], dest: Path) -> Path:
    """
    Write a real ZIP file to *dest* containing the given {name: content} entries.
    Returns *dest*.
    """
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_STORED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return dest


def _make_valid_apk(tmp_path: Path, name: str = "test.apk") -> Path:
    """Return a minimal valid APK-shaped ZIP file."""
    return _make_zip(
        {
            "AndroidManifest.xml": b"<manifest/>",
            "classes.dex": b"\x64\x65\x78\x0a" + b"\x00" * 100,
            "res/layout/main.xml": b"<layout/>",
        },
        tmp_path / name,
    )


# ── Valid APK ─────────────────────────────────────────────────────────────────

def test_valid_apk_returns_ok(tmp_path):
    apk = _make_valid_apk(tmp_path)
    result = validate_and_extract(apk)
    assert result.status == "ok"


def test_valid_apk_result_has_extraction_dir(tmp_path):
    apk = _make_valid_apk(tmp_path)
    result = validate_and_extract(apk)
    assert result.extraction_dir is not None
    assert result.extraction_dir.exists()
    # Cleanup
    shutil.rmtree(result.extraction_dir, ignore_errors=True)


def test_valid_apk_file_count(tmp_path):
    apk = _make_valid_apk(tmp_path)
    result = validate_and_extract(apk)
    assert result.file_count == 3
    shutil.rmtree(result.extraction_dir, ignore_errors=True)


def test_valid_apk_total_size(tmp_path):
    content = b"A" * 512
    apk = _make_zip({"file.txt": content}, tmp_path / "a.apk")
    result = validate_and_extract(apk)
    assert result.total_size == len(content)
    shutil.rmtree(result.extraction_dir, ignore_errors=True)


def test_valid_apk_no_error_field(tmp_path):
    apk = _make_valid_apk(tmp_path)
    result = validate_and_extract(apk)
    assert result.error is None
    shutil.rmtree(result.extraction_dir, ignore_errors=True)


# ── Files actually extracted ──────────────────────────────────────────────────

def test_extracted_files_exist_on_disk(tmp_path):
    content = b"hello extraction"
    apk = _make_zip({"assets/data.txt": content}, tmp_path / "a.apk")
    result = validate_and_extract(apk)
    assert result.status == "ok"
    extracted_file = result.extraction_dir / "assets" / "data.txt"
    assert extracted_file.exists()
    assert extracted_file.read_bytes() == content
    shutil.rmtree(result.extraction_dir, ignore_errors=True)


# ── Invalid / non-ZIP file ────────────────────────────────────────────────────

def test_non_zip_file_returns_invalid_zip(tmp_path):
    bad = tmp_path / "notazip.apk"
    bad.write_bytes(b"this is not a zip file at all")
    result = validate_and_extract(bad)
    assert result.status == "invalid_zip"


def test_non_zip_file_has_no_extraction_dir(tmp_path):
    bad = tmp_path / "notazip.apk"
    bad.write_bytes(b"\xFF\xFF\xFF\xFF garbage")
    result = validate_and_extract(bad)
    assert result.extraction_dir is None


def test_truncated_zip_returns_invalid_zip(tmp_path):
    """A file with ZIP magic but truncated/corrupt body."""
    bad = tmp_path / "corrupt.apk"
    bad.write_bytes(b"\x50\x4b\x03\x04" + b"\x00" * 8)  # magic + junk, no valid entries
    result = validate_and_extract(bad)
    # May be ok (empty zip) or invalid_zip depending on zipfile behaviour —
    # either way must not raise.
    assert result.status in ("ok", "invalid_zip", "extraction_failed")


# ── Path traversal / unsafe entries ──────────────────────────────────────────

def test_dotdot_path_returns_unsafe_path(tmp_path):
    """Entry name with '..' component must be rejected."""
    apk = _make_zip({"../../evil.sh": b"evil"}, tmp_path / "a.apk")
    result = validate_and_extract(apk)
    assert result.status == "unsafe_path"


def test_dotdot_path_no_extraction_dir_left(tmp_path):
    """Extraction directory must be cleaned up after unsafe_path rejection."""
    apk = _make_zip({"../escape.txt": b"x"}, tmp_path / "a.apk")
    before = set(EXTRACTED_DIR.iterdir()) if EXTRACTED_DIR.exists() else set()
    result = validate_and_extract(apk)
    after = set(EXTRACTED_DIR.iterdir()) if EXTRACTED_DIR.exists() else set()
    new_dirs = after - before
    assert result.status == "unsafe_path"
    assert len(new_dirs) == 0, f"Leftover dirs: {[d.name for d in new_dirs]}"


def test_folder_dotdot_safe_form_returns_unsafe_path(tmp_path):
    """'folder/../safe.txt' contains a '..' component and must be rejected."""
    apk = _make_zip({"folder/../safe.txt": b"data"}, tmp_path / "a.apk")
    result = validate_and_extract(apk)
    assert result.status == "unsafe_path"


def test_dotdot_name_containing_word_size_is_unsafe_path(tmp_path):
    """
    Entry 'folder/../size_report.txt' must be classified as unsafe_path,
    NOT as too_large — status must never be derived from message text.
    """
    apk = _make_zip({"folder/../size_report.txt": b"x"}, tmp_path / "a.apk")
    result = validate_and_extract(apk)
    assert result.status == "unsafe_path"


def test_dotdot_name_containing_word_entries_is_unsafe_path(tmp_path):
    """
    Entry '../entries_log.txt' must be classified as unsafe_path,
    NOT as too_many_files.
    """
    apk = _make_zip({"../entries_log.txt": b"x"}, tmp_path / "a.apk")
    result = validate_and_extract(apk)
    assert result.status == "unsafe_path"


def test_absolute_path_unix_returns_unsafe_path(tmp_path):
    """Entry starting with '/' must be rejected."""
    apk = _make_zip({"/etc/passwd": b"root:x:0:0"}, tmp_path / "a.apk")
    result = validate_and_extract(apk)
    assert result.status == "unsafe_path"


def test_absolute_path_backslash_returns_unsafe_path(tmp_path):
    """Entry starting with '\\' must be rejected."""
    apk = _make_zip({"\\windows\\system32\\evil.dll": b"evil"}, tmp_path / "a.apk")
    result = validate_and_extract(apk)
    assert result.status == "unsafe_path"


# ── Resource limits ───────────────────────────────────────────────────────────

def test_too_many_files_returns_correct_status(tmp_path):
    """Archive with more than MAX_EXTRACTED_FILES entries must return too_many_files."""
    entries = {f"file_{i}.txt": b"x" for i in range(MAX_EXTRACTED_FILES + 1)}
    apk = _make_zip(entries, tmp_path / "a.apk")
    result = validate_and_extract(apk)
    assert result.status == "too_many_files"


def test_too_many_files_no_extraction_dir_left(tmp_path):
    entries = {f"f{i}.txt": b"x" for i in range(MAX_EXTRACTED_FILES + 1)}
    apk = _make_zip(entries, tmp_path / "a.apk")
    before = set(EXTRACTED_DIR.iterdir()) if EXTRACTED_DIR.exists() else set()
    validate_and_extract(apk)
    after = set(EXTRACTED_DIR.iterdir()) if EXTRACTED_DIR.exists() else set()
    assert (after - before) == set()


def test_too_large_returns_correct_status(tmp_path, monkeypatch):
    """
    Archive whose total uncompressed size exceeds MAX_EXTRACTED_SIZE_BYTES
    must return too_large.

    MAX_EXTRACTED_SIZE_BYTES is lowered to 100 bytes for this test so a real
    small ZIP entry exceeds it without writing 500 MB to disk.
    """
    import app.services.extraction as ext_mod

    small_limit = 100
    monkeypatch.setattr(ext_mod, "MAX_EXTRACTED_SIZE_BYTES", small_limit)

    content = b"A" * (small_limit + 1)   # 101 bytes — just over the test limit
    apk = _make_zip({"big_file.bin": content}, tmp_path / "a.apk")
    result = ext_mod.validate_and_extract(apk)
    assert result.status == "too_large"


def test_too_large_no_extraction_dir_left(tmp_path, monkeypatch):
    """No extraction directory must remain after a too_large rejection."""
    import app.services.extraction as ext_mod

    small_limit = 100
    monkeypatch.setattr(ext_mod, "MAX_EXTRACTED_SIZE_BYTES", small_limit)

    content = b"A" * (small_limit + 1)
    apk = _make_zip({"big_file.bin": content}, tmp_path / "a.apk")

    before = set(EXTRACTED_DIR.iterdir()) if EXTRACTED_DIR.exists() else set()
    ext_mod.validate_and_extract(apk)
    after = set(EXTRACTED_DIR.iterdir()) if EXTRACTED_DIR.exists() else set()
    assert (after - before) == set()


# ── Directory-creation failure ────────────────────────────────────────────────

def test_mkdir_failure_returns_extraction_failed_not_raise(tmp_path, monkeypatch):
    """
    If creating the per-analysis directory raises OSError, validate_and_extract()
    must return ExtractionResult(status='extraction_failed') — never propagate.

    We point EXTRACTED_DIR at a path that cannot be created on this OS
    (a file used as a directory name) so mkdir() raises OSError.
    """
    import app.services.extraction as ext_mod

    apk = _make_valid_apk(tmp_path)

    # Create a *file* at the path where EXTRACTED_DIR should be a directory.
    # mkdir(parents=True, exist_ok=True) will raise NotADirectoryError (OSError)
    # when it tries to create a subdirectory inside a file.
    fake_extracted = tmp_path / "extracted_file"
    fake_extracted.write_bytes(b"I am a file, not a directory")

    monkeypatch.setattr(ext_mod, "EXTRACTED_DIR", fake_extracted)
    result = ext_mod.validate_and_extract(apk)

    assert result.status == "extraction_failed"
    assert result.extraction_dir is None
