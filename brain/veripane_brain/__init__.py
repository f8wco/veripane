"""VeriPane Brain — asynchronous multimodal planning, grounding, and safety gatekeeper."""

from __future__ import annotations

import subprocess
from functools import lru_cache
from pathlib import Path

__version__ = "0.20.0"


@lru_cache(maxsize=1)
def get_build_version() -> str:
    """Returns semantic version with git short commit hash when available (e.g. '0.2.0+a1b2c3d')."""
    repo_root = Path(__file__).resolve().parents[2]
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(repo_root),
            stderr=subprocess.DEVNULL,
            timeout=1.5,
        )
        sha = out.decode("ascii", errors="ignore").strip()
        if sha:
            return f"{__version__}+{sha}"
    except Exception:
        pass
    return __version__
