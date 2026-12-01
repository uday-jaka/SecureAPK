"""
SecureAPK — Application Configuration
Phase 1: Basic configuration placeholders.
"""

import os
from pathlib import Path

# ── Base paths ────────────────────────────────────────────────────────────────
BASE_DIR: Path = Path(__file__).resolve().parent.parent

# ── File storage ──────────────────────────────────────────────────────────────
# Maximum allowed APK upload size (200 MB)
MAX_APK_SIZE_BYTES: int = 200 * 1024 * 1024

# Data root directory
_DATA_DIR_ENV = os.getenv("SECUREAPK_DATA_DIR")
if _DATA_DIR_ENV:
    DATA_DIR = Path(_DATA_DIR_ENV)
else:
    DATA_DIR = BASE_DIR / "data"

# Directory where validated, UUID-renamed APK files are stored.
# Relative to DATA_DIR.
UPLOAD_DIR: Path = DATA_DIR / "uploads"

# Root directory under which per-analysis extraction subdirectories are created.
# Each analysis gets its own UUID-named subdirectory; it is deleted after analysis.
EXTRACTED_DIR: Path = DATA_DIR / "extracted"

# Directory for generated reports (JSON and PDF)
REPORTS_DIR: Path = DATA_DIR / "reports"

# Directory for analysis results JSON
RESULTS_DIR: Path = DATA_DIR / "results"

# ── Extraction resource limits ────────────────────────────────────────────────
# Maximum total uncompressed size of all entries in a single APK (500 MB).
MAX_EXTRACTED_SIZE_BYTES: int = 500 * 1024 * 1024

# Maximum number of ZIP entries permitted in a single APK.
MAX_EXTRACTED_FILES: int = 10_000

# ── Database ──────────────────────────────────────────────────────────────────
DATABASE_URL: str = os.getenv(
    "DATABASE_URL",
    f"sqlite:///{DATA_DIR / 'secureapk.db'}",
)

# ── Application metadata ──────────────────────────────────────────────────────
APP_TITLE: str = "SecureAPK"
APP_DESCRIPTION: str = (
    "A Unified Static Analysis Framework for Security and "
    "Privacy Assessment of Android APKs"
)
APP_VERSION: str = "0.1.0"
