"""Builds the zero-install, Smart-App-Control-safe portable VeriPane distribution.

Outputs (inside `dist/`, gitignored):
  - `dist/veripane-portable.pyz`  : Single-file Python zipapp bundling `veripane_core_py` + `veripane_brain`
                                   (zero unsigned `.exe`/`.pyd`; runs via Microsoft-signed `python.exe`)
  - `dist/veripane-portable-win64.zip`: Drop-in portable archive with `.pyz`, `veripane.cmd`,
                                       `secrets.env.example`, and `SKILL.md`
  - `dist/SHA256SUMS.txt`        : Reproducible SHA-256 checksums
"""

from __future__ import annotations

import hashlib
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import zipapp
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"

MAIN_ENTRY = '''"""Entry point for single-file veripane-portable.pyz."""
from __future__ import annotations
import sys

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

from veripane_brain.setup_cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
'''


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _copy_pkg(src: Path, dst: Path) -> None:
    def _ignore(_dir: str, names: list[str]) -> set[str]:
        return {n for n in names if n in ("__pycache__", ".pytest_cache") or n.endswith((".pyc", ".pyo"))}

    shutil.copytree(src, dst, ignore=_ignore)


def build_portable(*, skip_doctor: bool = False) -> dict:
    DIST.mkdir(parents=True, exist_ok=True)
    pyz_path = DIST / "veripane-portable.pyz"
    zip_path = DIST / "veripane-portable-win64.zip"
    sums_path = DIST / "SHA256SUMS.txt"

    with tempfile.TemporaryDirectory(prefix="veripane_pyz_stage_") as tmp:
        stage = Path(tmp)
        _copy_pkg(ROOT / "core_py" / "veripane_core_py", stage / "veripane_core_py")
        _copy_pkg(ROOT / "brain" / "veripane_brain", stage / "veripane_brain")
        (stage / "__main__.py").write_text(MAIN_ENTRY, encoding="utf-8")

        if pyz_path.exists():
            pyz_path.unlink()
        zipapp.create_archive(
            source=stage,
            target=pyz_path,
            compressed=True,
        )

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.write(pyz_path, arcname="veripane-portable.pyz")
        zf.write(ROOT / "veripane.cmd", arcname="veripane.cmd")
        zf.write(ROOT / "config" / "secrets.env.example", arcname="secrets.env.example")
        zf.write(ROOT / "skills" / "veripane-computer-use" / "SKILL.md", arcname="SKILL.md")

    pyz_sha = _sha256(pyz_path)
    zip_sha = _sha256(zip_path)
    sums_path.write_text(
        f"{pyz_sha}  {pyz_path.name}\n{zip_sha}  {zip_path.name}\n",
        encoding="utf-8",
        newline="\n",
    )

    # Benchmark real cold-start time of the single-file .pyz under clean environment (NO PYTHONPATH!)
    clean_env = {k: v for k, v in dict(__import__("os").environ).items() if k.upper() != "PYTHONPATH"}
    help_times: list[float] = []
    for _ in range(5):
        t0 = time.perf_counter()
        p = subprocess.run(
            [sys.executable, str(pyz_path), "--help"],
            env=clean_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        assert p.returncode == 0, f"Portable --help failed: {p.stderr}"
        help_times.append((time.perf_counter() - t0) * 1000.0)

    p_setup = subprocess.run(
        [sys.executable, str(pyz_path), "setup", "--target", "all", "--transport", "stdio", "--json"],
        env=clean_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert p_setup.returncode == 0, f"Portable setup failed: {p_setup.stderr}"

    p_mcp = subprocess.run(
        [sys.executable, str(pyz_path), "mcp", "--help"],
        env=clean_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15,
    )
    assert p_mcp.returncode == 0, f"Portable mcp --help failed: {p_mcp.stderr}"

    doc_ms: float | None = None
    if not skip_doctor:
        t_doc = time.perf_counter()
        p_doc = subprocess.run(
            [sys.executable, str(pyz_path), "doctor", "--json"],
            env=clean_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        doc_ms = round((time.perf_counter() - t_doc) * 1000.0, 1)
        assert p_doc.returncode == 0, f"Portable doctor failed: {p_doc.stderr}"

    return {
        "pyz_path": str(pyz_path),
        "pyz_size_bytes": pyz_path.stat().st_size,
        "pyz_size_kb": round(pyz_path.stat().st_size / 1024.0, 1),
        "pyz_sha256": pyz_sha,
        "zip_path": str(zip_path),
        "zip_size_bytes": zip_path.stat().st_size,
        "zip_size_kb": round(zip_path.stat().st_size / 1024.0, 1),
        "zip_sha256": zip_sha,
        "sums_path": str(sums_path),
        "cold_start_help_p50_ms": round(statistics.median(help_times), 1),
        "cold_start_help_min_ms": round(min(help_times), 1),
        "cold_start_help_max_ms": round(max(help_times), 1),
        "cold_start_doctor_ms": doc_ms,
        "sac_passed_without_pythonpath": True,
    }


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Build VeriPane portable .pyz, .zip, and SHA256SUMS.txt")
    parser.add_argument(
        "--ci",
        "--skip-doctor",
        dest="skip_doctor",
        action="store_true",
        help="Skip live interactive desktop doctor check (for headless CI runners)",
    )
    args = parser.parse_args()
    info = build_portable(skip_doctor=args.skip_doctor)
    print(json.dumps(info, ensure_ascii=False, indent=2))
