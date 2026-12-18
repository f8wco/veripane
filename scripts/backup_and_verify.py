"""VeriPane 24-hour auto-iteration mandatory pre-change backup & restore verifier.

Implements Charter Section ①:
  1. Creates & pushes git tag `backup-<version>-<YYYYMMDD>` at current clean HEAD.
  2. Builds a full self-contained local backup under `C:\\MuseDispatch\\veripane-backups\\<version>-<YYYYMMDD-HHMMSS>\\`:
     - `repo-source.zip` (via `git archive HEAD` — guaranteed zero `.secrets`/untracked files)
     - `repo.bundle` (via `git bundle create --all` — complete offline Git history & tags)
     - `artifacts/` (`veripane-portable.pyz`, `veripane-portable-win64.zip`, `SHA256SUMS.txt`, configs, READMEs)
     - `release_assets/` (downloaded published GitHub Release assets for `<version>`, if published)
     - `BACKUP_MANIFEST.json` & `BACKUP_SHA256SUMS.txt`
  3. Performs real clean-room restore verification (SHA-256 check, `git clone` from bundle,
     unzip + core pytest check, and clean-`PYTHONPATH` execution of backed-up `.pyz`).
  4. Retains the latest 10 backup directories (deletes ONLY oldest VeriPane backup dirs with `BACKUP_MANIFEST.json`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BACKUP_ROOT = Path(r"C:\MuseDispatch\veripane-backups")
_BACKUP_DIR_RX = re.compile(r"^v\d+\.\d+\.\d+(?:[-+.\w]*)?-\d{8}-\d{6}$")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _run(cmd: list[str], *, cwd: Path = ROOT, env: dict | None = None, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=check,
    )


def create_and_verify_backup(
    *,
    version: str,
    backup_root: Path = DEFAULT_BACKUP_ROOT,
    keep: int = 10,
    push_tag: bool = True,
    repo_slug: str = "f8wco/veripane",
) -> dict:
    ver_tag = version if version.startswith("v") else f"v{version}"
    now = datetime.now()
    date_str = now.strftime("%Y%m%d")
    stamp = now.strftime("%Y%m%d-%H%M%S")
    backup_tag = f"backup-{ver_tag}-{date_str}"

    head_sha = _run(["git", "rev-parse", "HEAD"]).stdout.strip()
    dirty = _run(["git", "status", "--porcelain"]).stdout.strip()
    if dirty:
        # Allow ONLY this script itself if not yet committed; warn clearly otherwise
        dirty_lines = [ln for ln in dirty.splitlines() if ln.strip()]
        non_backup_dirty = [ln for ln in dirty_lines if "scripts/backup_and_verify.py" not in ln]
        if non_backup_dirty:
            raise RuntimeError(f"Refusing backup on dirty working tree: {non_backup_dirty}")

    # 1. Create (or verify existing) git backup tag pointing at HEAD, then push to origin
    existing_tag = _run(["git", "tag", "-l", backup_tag]).stdout.strip()
    if not existing_tag:
        _run(["git", "tag", "-a", backup_tag, "-m", f"Auto-iteration verified backup for {ver_tag} ({head_sha[:7]})"])
    else:
        tag_target = _run(["git", "rev-list", "-n", "1", backup_tag]).stdout.strip()
        if tag_target != head_sha:
            backup_tag = f"backup-{ver_tag}-{stamp}"
            _run(["git", "tag", "-a", backup_tag, "-m", f"Auto-iteration verified backup for {ver_tag} ({head_sha[:7]})"])

    tag_pushed = False
    if push_tag:
        p_push = _run(["git", "push", "origin", backup_tag], check=False)
        if p_push.returncode != 0:
            raise RuntimeError(f"Failed to push backup tag {backup_tag}: {p_push.stderr}")
        tag_pushed = True

    # 2. Prepare local backup directory
    backup_root.mkdir(parents=True, exist_ok=True)
    backup_dir = backup_root / f"{ver_tag}-{stamp}"
    backup_dir.mkdir(parents=True, exist_ok=False)

    source_zip = backup_dir / "repo-source.zip"
    bundle_path = backup_dir / "repo.bundle"
    artifacts_dir = backup_dir / "artifacts"
    release_dir = backup_dir / "release_assets"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    release_dir.mkdir(parents=True, exist_ok=True)

    # Clean tracked source archive (zero .secrets / logs)
    _run(["git", "archive", "--format=zip", "--output", str(source_zip), "HEAD"])
    # Complete offline git history + tags bundle
    _run(["git", "bundle", "create", str(bundle_path), "--all"])

    # Ensure portable build artifacts exist in dist/
    dist_pyz = ROOT / "dist" / "veripane-portable.pyz"
    if not dist_pyz.is_file():
        _run([sys.executable, str(ROOT / "scripts" / "build_portable.py"), "--ci"])

    for src in (
        ROOT / "dist" / "veripane-portable.pyz",
        ROOT / "dist" / "veripane-portable-win64.zip",
        ROOT / "dist" / "SHA256SUMS.txt",
        ROOT / "README.md",
        ROOT / "README.zh-CN.md",
        ROOT / "LICENSE",
        ROOT / "brain" / "config.example.toml",
        ROOT / "config" / "secrets.env.example",
    ):
        if src.is_file():
            shutil.copy2(src, artifacts_dir / src.name)

    # Download published GitHub Release assets for `ver_tag` if publicly available
    downloaded_release_assets: list[str] = []
    try:
        rel_url = f"https://api.github.com/repos/{repo_slug}/releases/tags/{ver_tag}"
        req = urllib.request.Request(rel_url, headers={"User-Agent": "veripane-backup"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            rel_data = json.loads(resp.read().decode("utf-8"))
        for asset in rel_data.get("assets", []):
            aname = asset["name"]
            aurl = asset["browser_download_url"]
            with urllib.request.urlopen(urllib.request.Request(aurl, headers={"User-Agent": "veripane-backup"}), timeout=30) as aresp:
                (release_dir / aname).write_bytes(aresp.read())
            downloaded_release_assets.append(aname)
    except Exception as exc:
        (release_dir / "_release_fetch_note.txt").write_text(f"Release {ver_tag} fetch skipped/unavailable: {exc}\n", encoding="utf-8")

    # 3. Compute complete SHA-256 manifest of all backup payload files
    payload_files = sorted(
        p for p in backup_dir.rglob("*") if p.is_file() and p.name not in ("BACKUP_MANIFEST.json", "BACKUP_SHA256SUMS.txt")
    )
    checksums: dict[str, dict] = {}
    sum_lines: list[str] = []
    for pf in payload_files:
        rel = pf.relative_to(backup_dir).as_posix()
        sha = _sha256_file(pf)
        checksums[rel] = {"size_bytes": pf.stat().st_size, "sha256": sha}
        sum_lines.append(f"{sha}  {rel}")

    sums_file = backup_dir / "BACKUP_SHA256SUMS.txt"
    sums_file.write_text("\n".join(sum_lines) + "\n", encoding="utf-8", newline="\n")

    # 4. MANDATORY CLEAN-ROOM RESTORE VERIFICATION
    verify_tmp = Path(tempfile.mkdtemp(prefix="veripane_restore_verify_"))
    try:
        # 4a. Re-verify every SHA-256 in BACKUP_SHA256SUMS.txt
        for line in sums_file.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            exp_sha, rel = line.split("  ", 1)
            act_sha = _sha256_file(backup_dir / rel)
            if act_sha != exp_sha:
                raise RuntimeError(f"Backup checksum mismatch on {rel}: {act_sha} != {exp_sha}")

        # 4b. Clone from offline git bundle & verify exact HEAD SHA + backup tag
        cloned_dir = verify_tmp / "cloned"
        _run(["git", "clone", str(bundle_path), str(cloned_dir)], cwd=verify_tmp)
        cloned_head = _run(["git", "rev-parse", "HEAD"], cwd=cloned_dir).stdout.strip()
        cloned_tag_sha = _run(["git", "rev-list", "-n", "1", backup_tag], cwd=cloned_dir).stdout.strip()
        if cloned_head != head_sha or cloned_tag_sha != head_sha:
            raise RuntimeError(f"Bundle restore HEAD/tag mismatch: head={cloned_head} tag={cloned_tag_sha} expected={head_sha}")

        # 4c. Unzip repo-source.zip & verify core safety unit test runs cleanly from restored source
        src_restore = verify_tmp / "restored_src"
        with zipfile.ZipFile(source_zip, "r") as zf:
            zf.extractall(src_restore)
            zip_file_count = len(zf.namelist())
        restore_env = dict(os.environ)
        restore_env["PYTHONPATH"] = f"{src_restore / 'core_py'}{os.pathsep}{src_restore / 'brain'}"
        p_test = _run(
            [sys.executable, "-m", "pytest", "core_py/tests/test_safety.py", "-q"],
            cwd=src_restore,
            env=restore_env,
            check=False,
        )
        if p_test.returncode != 0:
            raise RuntimeError(f"Restored source pytest failed: {p_test.stdout}\n{p_test.stderr}")

        # 4d. Run backed-up portable .pyz in clean environment (NO PYTHONPATH!)
        clean_env = {k: v for k, v in os.environ.items() if k.upper() != "PYTHONPATH"}
        backed_pyz = artifacts_dir / "veripane-portable.pyz"
        p_pyz = _run([sys.executable, str(backed_pyz), "doctor", "--json"], cwd=verify_tmp, env=clean_env, check=False)
        if p_pyz.returncode != 0:
            raise RuntimeError(f"Backed-up .pyz doctor failed: {p_pyz.stderr}")
        doc_json = json.loads(p_pyz.stdout)
        if not doc_json.get("ok"):
            raise RuntimeError(f"Backed-up .pyz doctor ok=False: {doc_json}")
    finally:
        shutil.rmtree(verify_tmp, ignore_errors=True)

    manifest = {
        "version": ver_tag,
        "backup_tag": backup_tag,
        "tag_pushed": tag_pushed,
        "head_sha": head_sha,
        "created_at": now.isoformat(timespec="seconds"),
        "backup_dir": str(backup_dir),
        "payload_file_count": len(payload_files),
        "source_zip_entry_count": zip_file_count,
        "release_assets_backed_up": downloaded_release_assets,
        "restore_verified": {
            "all_sha256_matched": True,
            "bundle_clone_head_matched": True,
            "restored_source_pytest_passed": True,
            "backed_up_pyz_doctor_ok": True,
            "backed_up_pyz_version": doc_json.get("version", ""),
        },
        "files": checksums,
    }
    (backup_dir / "BACKUP_MANIFEST.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 5. Retention policy: keep latest `keep` own backup directories sorted CHRONOLOGICALLY
    # (by trailing YYYYMMDD-HHMMSS timestamp, NEVER lexicographically by semver string!)
    def _backup_sort_key(d: Path) -> tuple[str, float, str]:
        m = re.search(r"(\d{8}-\d{6})$", d.name)
        ts = m.group(1) if m else ""
        return (ts, d.stat().st_mtime, d.name)

    own_backups = sorted(
        (
            d
            for d in backup_root.iterdir()
            if d.is_dir() and _BACKUP_DIR_RX.match(d.name) and (d / "BACKUP_MANIFEST.json").is_file()
        ),
        key=_backup_sort_key,
    )
    pruned: list[str] = []
    while len(own_backups) > keep:
        oldest = own_backups.pop(0)
        shutil.rmtree(oldest, ignore_errors=True)
        pruned.append(oldest.name)

    manifest["retention"] = {
        "keep_limit": keep,
        "remaining_backups": [d.name for d in own_backups],
        "pruned_oldest": pruned,
    }
    (backup_dir / "BACKUP_MANIFEST.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create & verify a VeriPane pre-change backup (Charter §1)")
    parser.add_argument("--version", required=True, help="Current releasable version (e.g. v0.3.0)")
    parser.add_argument("--backup-root", default=str(DEFAULT_BACKUP_ROOT))
    parser.add_argument("--keep", type=int, default=10)
    parser.add_argument("--no-push-tag", action="store_true")
    args = parser.parse_args(argv)

    rep = create_and_verify_backup(
        version=args.version,
        backup_root=Path(args.backup_root),
        keep=args.keep,
        push_tag=not args.no_push_tag,
    )
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
