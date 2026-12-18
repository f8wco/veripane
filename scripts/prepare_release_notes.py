"""Validates dist/SHA256SUMS.txt against built artifacts and renders GitHub Release notes."""

from __future__ import annotations

import argparse
import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def verify_and_render(*, tag: str, dist_dir: Path, notes_dir: Path, out_file: Path) -> dict:
    sums_path = dist_dir / "SHA256SUMS.txt"
    if not sums_path.is_file():
        raise FileNotFoundError(f"Missing checksum manifest: {sums_path}")

    lines = [ln.strip() for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if len(lines) < 2:
        raise ValueError(f"Expected at least 2 checksum entries in {sums_path}, got {len(lines)}")

    verified: list[tuple[str, int, str]] = []
    for ln in lines:
        m = re.match(r"^([0-9a-f]{64})  (.+)$", ln)
        if not m:
            raise ValueError(f"Malformed SHA256SUMS line: {ln!r}")
        expected, fname = m.group(1), m.group(2)
        fpath = dist_dir / fname
        if not fpath.is_file():
            raise FileNotFoundError(f"Checksum target missing: {fpath}")
        actual = hashlib.sha256(fpath.read_bytes()).hexdigest()
        if actual != expected:
            raise ValueError(f"SHA-256 mismatch for {fname}: actual={actual} expected={expected}")
        verified.append((fname, fpath.stat().st_size, actual))

    notes_src = notes_dir / f"{tag}.md"
    if notes_src.is_file():
        body = notes_src.read_text(encoding="utf-8").rstrip()
    else:
        body = (
            f"# VeriPane {tag}\n\n"
            "Portable Windows Computer-Use MCP Plugin & Desktop Agent release.\n"
            "See [README.md](https://github.com/f8wco/veripane#readme) / "
            "[README.zh-CN.md](https://github.com/f8wco/veripane/blob/main/README.zh-CN.md)."
        )

    rows = "\n".join(f"| `{fn}` | {sz:,} bytes ({sz / 1024.0:.1f} KB) | `{h[:16]}...` |" for fn, sz, h in verified)
    sums_text = sums_path.read_text(encoding="utf-8").strip()
    appendix = (
        "\n\n---\n\n"
        "### Release Assets & SHA-256 Checksums / 发布资产与 SHA-256 校验值\n\n"
        "| File | Size | SHA-256 (prefix) |\n"
        "|---|---:|---|\n"
        f"{rows}\n"
        "| `SHA256SUMS.txt` | Full checksum manifest | Verified in CI |\n\n"
        "```text\n"
        f"{sums_text}\n"
        "```\n"
    )
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(body + appendix, encoding="utf-8", newline="\n")
    return {
        "tag": tag,
        "notes_source": str(notes_src) if notes_src.is_file() else "fallback",
        "out_file": str(out_file),
        "out_bytes": out_file.stat().st_size,
        "verified_assets": [
            {"name": fn, "size_bytes": sz, "sha256": h} for fn, sz, h in verified
        ],
    }


def main(argv: list[str] | None = None) -> int:
    import json

    parser = argparse.ArgumentParser(description="Verify SHA256SUMS.txt and render GitHub Release notes")
    parser.add_argument("--tag", required=True, help="Release tag (e.g. v0.2.0)")
    parser.add_argument("--dist-dir", default=str(ROOT / "dist"))
    parser.add_argument("--notes-dir", default=str(ROOT / "docs" / "releases"))
    parser.add_argument("--out", required=True, help="Output markdown path for gh release --notes-file")
    args = parser.parse_args(argv)

    rep = verify_and_render(
        tag=args.tag,
        dist_dir=Path(args.dist_dir),
        notes_dir=Path(args.notes_dir),
        out_file=Path(args.out),
    )
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
