"""Local secret loader reading gitignored `.secrets/env` files without ever exposing values.

Search order (never overrides already-set process environment variables):
  1. `<repo_root>/.secrets/env`
  2. `<repo_root>/.secrets/.env`
  3. `~/.config/veripane/env`
"""

from __future__ import annotations

import os
from pathlib import Path

KNOWN_SECRET_ENV_KEYS: tuple[str, ...] = (
    "OPENAI_API_KEY",
    "DEEPSEEK_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "DASHSCOPE_API_KEY",
    "OPENROUTER_API_KEY",
    "VERIPANE_API_KEY",
    "VERIPANE_IPC_TOKEN",
    "OLLAMA_HOST",
    "OLLAMA_MODEL",
)


def candidate_secret_paths(repo_root: Path | None = None) -> list[Path]:
    if repo_root is not None:
        root = repo_root
    else:
        here = Path(__file__).resolve()
        pyz_parent = next((p.parent for p in here.parents if p.suffix.lower() == ".pyz"), None)
        root = (
            (pyz_parent.parent if pyz_parent.name.lower() == "dist" else pyz_parent)
            if pyz_parent is not None
            else here.parents[2]
        )
    return [
        root / ".secrets" / "env",
        root / ".secrets" / ".env",
        Path.home() / ".config" / "veripane" / "env",
    ]


def parse_env_lines(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        out[key] = val
    return out


def load_local_secrets(repo_root: Path | None = None) -> list[str]:
    """Loads key=value pairs from local gitignored `.secrets/env` into `os.environ` (setdefault).

    Returns ONLY the list of loaded key names (never secret values!).
    """
    loaded_keys: list[str] = []
    for path in candidate_secret_paths(repo_root):
        if not path.is_file():
            continue
        try:
            parsed = parse_env_lines(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        for k, v in parsed.items():
            if v and k not in os.environ:
                os.environ[k] = v
                loaded_keys.append(k)
    return loaded_keys


def inspect_secret_readiness(repo_root: Path | None = None) -> dict:
    """Returns redacted readiness metadata (booleans only; NEVER exposes secret values)."""
    load_local_secrets(repo_root)
    existing_files = [str(p) for p in candidate_secret_paths(repo_root) if p.is_file()]
    configured = {
        k: bool(os.getenv(k, "").strip())
        for k in KNOWN_SECRET_ENV_KEYS
    }
    return {
        "secret_files_found": existing_files,
        "recommended_secret_file": str((repo_root or Path(__file__).resolve().parents[2]) / ".secrets" / "env"),
        "configured_keys": configured,
        "any_cloud_key_configured": any(
            configured[k]
            for k in (
                "OPENAI_API_KEY",
                "DEEPSEEK_API_KEY",
                "GEMINI_API_KEY",
                "GOOGLE_API_KEY",
                "DASHSCOPE_API_KEY",
                "OPENROUTER_API_KEY",
                "VERIPANE_API_KEY",
            )
        ),
    }
