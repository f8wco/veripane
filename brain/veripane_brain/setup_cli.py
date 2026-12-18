"""One-click VeriPane Windows setup, host readiness `doctor`, and MCP config generator.

Subcommands:
  - `doctor [--json]`: Checks DPI, DXGI/GDI capture speed, COM UIA, GDI+ SAC-safe codec,
    Smart App Control status, `.secrets/env` readiness, local Ollama probe, and MCP port status.
  - `setup [--target claude-code|codex|cursor|antigravity|all] [--transport stdio|streamable-http] [--live] [--portable] [--json]`:
    Prints ready-to-paste, non-destructive MCP configuration snippets with resolved executable paths.
  - `bench [--json] [--micro-only] [--output FILE]`: Runs reproducible Windows latency benchmarks.
  - `run <playbook.json|-> [--live] [--session-id ID] [--no-verify] [--json]`:
    Runs a declarative JSON action batch through the full 4-tier Gatekeeper & Verifier (defaults to safe Dry-Run!).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import socket
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

from veripane_brain import get_build_version
from veripane_brain.secrets import inspect_secret_readiness

def _resolve_roots() -> tuple[Path, Path | None]:
    """Returns `(repo_or_app_root, active_pyz_path_or_none)` cleanly for both source and `.pyz` zipapp."""
    argv0 = Path(sys.argv[0]).resolve() if sys.argv and sys.argv[0] else None
    if argv0 is not None and argv0.suffix.lower() == ".pyz" and argv0.is_file():
        parent = argv0.parent
        repo_root = parent.parent if parent.name.lower() == "dist" else parent
        return (repo_root, argv0)
    here = Path(__file__).resolve()
    for p in here.parents:
        if p.suffix.lower() == ".pyz" and p.is_file():
            repo_root = p.parent.parent if p.parent.name.lower() == "dist" else p.parent
            return (repo_root, p)
    return (here.parents[2], None)


ROOT, ACTIVE_PYZ = _resolve_roots()


def _probe_tcp(host: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def _probe_ollama(host: str | None = None) -> dict[str, Any]:
    base = (host or os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")).strip().rstrip("/")
    try:
        req = urllib.request.Request(f"{base}/api/tags", headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            models = [str(m.get("name", "")) for m in data.get("models", []) if m.get("name")]
            return {"reachable": True, "host": base, "models": models}
    except Exception as exc:
        return {"reachable": False, "host": base, "models": [], "note": str(exc)[:120]}


def run_doctor() -> dict[str, Any]:
    if str(ROOT / "core_py") not in sys.path:
        sys.path.insert(0, str(ROOT / "core_py"))

    checks: list[dict[str, Any]] = []

    # 1. Python & Build version
    checks.append(
        {
            "name": "runtime",
            "ok": sys.version_info >= (3, 11),
            "detail": f"Python {sys.version.split()[0]} ({sys.executable}), VeriPane {get_build_version()}",
        }
    )

    # 2. Windows Smart App Control & SAC-safe GDI+ codec check
    pil_ok = False
    pil_err = ""
    try:
        from PIL import Image as _  # noqa: F401

        pil_ok = True
    except Exception as exc:
        pil_err = str(exc)

    from veripane_core_py.image_codec import _ensure_gdiplus

    gdip_ok = _ensure_gdiplus() if sys.platform == "win32" else False
    checks.append(
        {
            "name": "image_codec",
            "ok": pil_ok or gdip_ok,
            "pil_available": pil_ok,
            "gdiplus_sac_safe": gdip_ok,
            "detail": (
                "Pillow + GDI+ ready"
                if (pil_ok and gdip_ok)
                else (
                    f"Using Microsoft-signed gdiplus.dll SAC-safe codec (Pillow blocked/missing: {pil_err[:80]})"
                    if gdip_ok
                    else f"Pillow ready ({pil_ok})"
                )
            ),
        }
    )

    # 3. DPI + Screen Capture (DXGI / GDI)
    try:
        from veripane_core_py.capture import ScreenCapturer, is_interactive_desktop_available
        from veripane_core_py.dpi import init_dpi_awareness, query_monitors, query_monitors_detailed

        desktop_avail = is_interactive_desktop_available()
        dpi_ok = init_dpi_awareness()
        mon = query_monitors()[0]
        monitors_detailed = query_monitors_detailed()
        if not desktop_avail:
            checks.append(
                {
                    "name": "capture_and_dpi",
                    "ok": False,
                    "dpi_aware": dpi_ok,
                    "desktop_available": False,
                    "monitor": f"{mon.width}x{mon.height}@{mon.dpi_x}dpi",
                    "monitors_count": len(monitors_detailed),
                    "monitors": monitors_detailed,
                    "detail": "Interactive Windows desktop session is locked or RDP-disconnected; reconnect/unlock to capture frames",
                }
            )
        else:
            cap = ScreenCapturer(mon, scale_width=1280, jpeg_quality=78, min_dirty_ratio=0.0)
            t0 = time.perf_counter()
            pkt = cap.capture_next(force=True)
            cap_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            backend = cap.backend_name
            cap.close()
            checks.append(
                {
                    "name": "capture_and_dpi",
                    "ok": pkt is not None,
                    "dpi_aware": dpi_ok,
                    "desktop_available": True,
                    "monitor": f"{mon.width}x{mon.height}@{mon.dpi_x}dpi",
                    "monitors_count": len(monitors_detailed),
                    "monitors": monitors_detailed,
                    "backend": backend,
                    "sample_capture_ms": cap_ms,
                    "detail": f"{backend}: {mon.width}x{mon.height} -> {pkt.encoded_width}x{pkt.encoded_height} in {cap_ms}ms ({len(monitors_detailed)} monitor(s))"
                    if pkt
                    else "Capture returned empty frame",
                }
            )
    except Exception as exc:
        checks.append({"name": "capture_and_dpi", "ok": False, "detail": str(exc)})

    # 4. Windows COM IUIAutomation
    try:
        from veripane_core_py.dpi import query_monitors
        from veripane_core_py.uia import capture_uia_snapshot

        mon = query_monitors()[0]
        t0 = time.perf_counter()
        fg, elems = capture_uia_snapshot(mon, max_elements=30)
        uia_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        checks.append(
            {
                "name": "windows_uia",
                "ok": fg is not None,
                "foreground": fg.process_name if fg else "",
                "elements_sampled": len(elems),
                "sample_uia_ms": uia_ms,
                "detail": f"Foreground={fg.process_name if fg else 'none'}, {len(elems)} controls in {uia_ms}ms",
            }
        )
    except Exception as exc:
        checks.append({"name": "windows_uia", "ok": False, "detail": str(exc)})

    # 4b. Offline Windows.Media.Ocr readiness (<0.1ms DLL check, SAC-safe)
    try:
        from veripane_brain.win_ocr import is_windows_ocr_dll_present

        ocr_present = is_windows_ocr_dll_present()
        checks.append(
            {
                "name": "windows_ocr",
                "ok": True,  # Optional fallback; UIA+Vision works even without WinRT OCR
                "available": ocr_present,
                "engine": "Windows.Media.Ocr" if ocr_present else "unavailable",
                "detail": (
                    "Microsoft-signed Windows.Media.Ocr.dll ready (offline zero-UIA hybrid OCR fallback)"
                    if ocr_present
                    else "Windows.Media.Ocr.dll not present on this platform (UIA + VLM still available)"
                ),
            }
        )
    except Exception as exc:
        checks.append({"name": "windows_ocr", "ok": True, "available": False, "detail": str(exc)})

    # 5. Secrets & Model Providers (redacted booleans ONLY)
    sec = inspect_secret_readiness(ROOT)
    ollama = _probe_ollama()
    checks.append(
        {
            "name": "models_and_secrets",
            "ok": True,  # Zero-key local grounding + fast-path works out of the box!
            "any_cloud_key_configured": sec["any_cloud_key_configured"],
            "secret_files_found": sec["secret_files_found"],
            "recommended_secret_file": sec["recommended_secret_file"],
            "ollama": ollama,
            "detail": (
                "Cloud API key configured"
                if sec["any_cloud_key_configured"]
                else (
                    f"Local Ollama ready ({len(ollama['models'])} models)"
                    if ollama["reachable"]
                    else "Zero-key built-in Fast-Path + UIA/Vision ready (optional: add API key in .secrets/env or run Ollama)"
                )
            ),
        }
    )

    # 6. Loopback MCP HTTP Server status
    mcp_up = _probe_tcp("127.0.0.1", 18766)
    checks.append(
        {
            "name": "mcp_http_loopback",
            "ok": True,
            "listening": mcp_up,
            "endpoint": "http://127.0.0.1:18766/mcp",
            "detail": (
                "Listening on http://127.0.0.1:18766/mcp"
                if mcp_up
                else "Not currently running on 127.0.0.1:18766 (stdio MCP works on-demand, or start HTTP daemon)"
            ),
        }
    )

    # 7. Portable zipapp check
    pyz = ROOT / "dist" / "veripane-portable.pyz"
    checks.append(
        {
            "name": "portable_bundle",
            "ok": True,
            "built": pyz.is_file(),
            "path": str(pyz),
            "size_bytes": pyz.stat().st_size if pyz.is_file() else 0,
            "detail": (
                f"Portable bundle ready ({pyz.stat().st_size // 1024} KB)"
                if pyz.is_file()
                else "Not built yet (run: python scripts/build_portable.py)"
            ),
        }
    )

    all_required_ok = all(
        c["ok"] for c in checks if c["name"] in ("runtime", "image_codec", "capture_and_dpi", "windows_uia")
    )
    return {
        "ok": all_required_ok,
        "version": get_build_version(),
        "platform": sys.platform,
        "repo_root": str(ROOT),
        "checks": checks,
    }


def generate_mcp_configs(
    *,
    transport: str = "stdio",
    live: bool = True,
    portable: bool = False,
    http_port: int = 18766,
) -> dict[str, Any]:
    """Builds exact, non-destructive MCP configs for Claude Code, Codex, Cursor, and Antigravity."""
    py_exe = sys.executable
    pyz_path = ACTIVE_PYZ or (ROOT / "dist" / "veripane-portable.pyz")
    use_pyz = bool((portable or ACTIVE_PYZ is not None) and pyz_path.is_file())
    pythonpath = f"{ROOT / 'core_py'}{os.pathsep}{ROOT / 'brain'}"

    if transport == "streamable-http":
        url = f"http://127.0.0.1:{http_port}/mcp"
        start_cmd = (
            f'"{py_exe}" "{pyz_path}" mcp --transport streamable-http --host 127.0.0.1 --http-port {http_port}'
            + (" --live" if live else "")
            if use_pyz
            else (
                f'$env:PYTHONPATH="{pythonpath}"; '
                f'"{py_exe}" -m veripane_brain.mcp_server --transport streamable-http --host 127.0.0.1 --http-port {http_port}'
                + (" --live" if live else "")
            )
        )
        return {
            "transport": "streamable-http",
            "endpoint": url,
            "start_daemon_command": start_cmd,
            "claude_code": {
                "cli": f"claude mcp add --transport http veripane {url}",
                "config_file": ".mcp.json",
                "snippet": {"mcpServers": {"veripane": {"type": "http", "url": url}}},
            },
            "codex": {
                "config_file": "~/.codex/config.toml",
                "snippet_toml": f'[mcp_servers.veripane]\nurl = "{url}"\n',
            },
            "cursor": {
                "config_file": ".cursor/mcp.json",
                "snippet": {"mcpServers": {"veripane": {"url": url}}},
            },
            "antigravity": {
                "config_file": "~/.gemini/config/mcp_config.json",
                "snippet": {"mcpServers": {"veripane": {"serverUrl": url}}},
            },
        }

    # Default: zero-daemon stdio MCP
    if use_pyz:
        args = [str(pyz_path), "mcp", "--transport", "stdio"]
        if live:
            args.append("--live")
        env_block: dict[str, str] = {}
    else:
        args = ["-m", "veripane_brain.mcp_server", "--transport", "stdio"]
        if live:
            args.append("--live")
        env_block = {"PYTHONPATH": pythonpath}

    stdio_entry: dict[str, Any] = {"command": py_exe, "args": args}
    if env_block:
        stdio_entry["env"] = env_block

    toml_lines = [
        "[mcp_servers.veripane]",
        f'command = {json.dumps(py_exe)}',
        f"args = {json.dumps(args)}",
    ]
    if env_block:
        toml_lines.append("")
        toml_lines.append("[mcp_servers.veripane.env]")
        for k, v in env_block.items():
            toml_lines.append(f"{k} = {json.dumps(v)}")
    codex_toml = "\n".join(toml_lines) + "\n"

    claude_env = f"-e PYTHONPATH={pythonpath} " if env_block else ""
    claude_cli = f'claude mcp add {claude_env}veripane -- "{py_exe}" ' + " ".join(
        f'"{a}"' if " " in a else a for a in args
    )

    return {
        "transport": "stdio",
        "portable": bool(portable and pyz_path.exists()),
        "live": live,
        "claude_code": {
            "cli": claude_cli,
            "config_file": ".mcp.json",
            "snippet": {"mcpServers": {"veripane": stdio_entry}},
        },
        "codex": {
            "config_file": "~/.codex/config.toml",
            "snippet_toml": codex_toml,
        },
        "cursor": {
            "config_file": ".cursor/mcp.json",
            "snippet": {"mcpServers": {"veripane": stdio_entry}},
        },
        "antigravity": {
            "config_file": "~/.gemini/config/mcp_config.json",
            "snippet": {"mcpServers": {"veripane": stdio_entry}},
        },
    }


_VAR_EXACT_RX = re.compile(r"^\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}$")
_VAR_EMBED_RX = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")


def parse_cli_vars(raw_vars: list[str] | None) -> dict[str, str]:
    """Parses repeatable `--var KEY=VALUE` CLI flags strictly (zero eval)."""
    out: dict[str, str] = {}
    for item in raw_vars or []:
        if "=" not in item:
            raise ValueError(f"Invalid --var {item!r}: expected KEY=VALUE format")
        key, val = item.split("=", 1)
        k = key.strip()
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k):
            raise ValueError(f"Invalid --var key {k!r}: must match [A-Za-z_][A-Za-z0-9_]*")
        out[k] = val
    return out


def render_playbook_templates(obj: Any, variables: dict[str, Any]) -> Any:
    """Recursively resolves `{{var}}` placeholders in playbook JSON structures (zero eval, strict errors)."""
    missing: set[str] = set()

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            m_exact = _VAR_EXACT_RX.match(node)
            if m_exact:
                k = m_exact.group(1)
                if k in variables:
                    return variables[k]
                missing.add(k)
                return node
            if "{{" in node:
                def _sub(m: re.Match[str]) -> str:
                    k = m.group(1)
                    if k in variables:
                        return str(variables[k])
                    missing.add(k)
                    return m.group(0)
                return _VAR_EMBED_RX.sub(_sub, node)
            return node
        if isinstance(node, list):
            return [_walk(x) for x in node]
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        return node

    rendered = _walk(obj)
    if missing:
        raise ValueError(
            f"Unresolved playbook variable(s): {', '.join(sorted(missing))} "
            "(pass via --var KEY=VALUE or define defaults in playbook 'vars')"
        )
    return rendered


def load_playbook_payload(source: str, *, cli_vars: dict[str, Any] | None = None) -> dict[str, Any]:
    """Loads a JSON action playbook from a file path or '-' (stdin) and renders `{{var}}` templates."""
    src = str(source or "").strip()
    if not src:
        raise ValueError("Playbook path cannot be empty (pass a JSON file path or '-' for stdin)")
    if src == "-":
        raw_text = sys.stdin.read()
        default_name = "<stdin>"
    else:
        p = Path(src)
        if not p.is_file():
            raise FileNotFoundError(f"Playbook file not found: {p}")
        raw_text = p.read_text(encoding="utf-8-sig")
        default_name = p.name

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid playbook JSON ({default_name}): {exc}") from exc

    merged_vars: dict[str, Any] = {}
    if isinstance(parsed, dict) and parsed.get("vars") is not None:
        raw_defaults = parsed.get("vars")
        if not isinstance(raw_defaults, dict):
            raise ValueError(f"Playbook 'vars' ({default_name}) must be a JSON object")
        merged_vars.update(raw_defaults)
    if cli_vars:
        merged_vars.update(cli_vars)

    if isinstance(parsed, list):
        payload: dict[str, Any] = {
            "name": default_name,
            "actions": parsed,
            "expect": None,
            "target_text": "",
            "verify_after": True,
        }
    elif isinstance(parsed, dict):
        actions = parsed.get("actions")
        if not isinstance(actions, list):
            raise ValueError(f"Playbook object ({default_name}) must contain an 'actions' list")
        payload = {
            "name": str(parsed.get("name") or default_name),
            "actions": actions,
            "expect": parsed.get("expect"),
            "target_text": str(parsed.get("target_text") or ""),
            "verify_after": bool(parsed.get("verify_after", True)),
        }
    else:
        raise ValueError(f"Playbook ({default_name}) must be a JSON object or action list")

    rendered = render_playbook_templates(payload, merged_vars)
    rendered["resolved_vars_count"] = len(merged_vars)
    return rendered


async def run_playbook_async(
    playbook: dict[str, Any],
    *,
    live: bool = False,
    session_id: str = "",
    verify_after: bool | None = None,
) -> dict[str, Any]:
    """Executes a declarative JSON action playbook through VeriPanePluginRuntime."""
    if str(ROOT / "core_py") not in sys.path:
        sys.path.insert(0, str(ROOT / "core_py"))

    from veripane_brain.config import BrainConfig
    from veripane_brain.mcp_server import VeriPanePluginRuntime

    eff_verify = bool(playbook.get("verify_after", True)) if verify_after is None else bool(verify_after)
    rt = VeriPanePluginRuntime(
        config=BrainConfig(),
        embedded_core=True,
        core_live=bool(live),
        enable_hooks=bool(live),
        enable_overlay=bool(live),
        enable_hud=False,
    )
    try:
        res = await rt.tool_desktop_perform_actions(
            actions=list(playbook["actions"]),
            session_id=session_id,
            target_text=str(playbook.get("target_text") or ""),
            verify_after=eff_verify,
            expect=playbook.get("expect"),
        )
    finally:
        await rt.shutdown()
    return {
        "playbook": str(playbook.get("name") or ""),
        "mode": "live" if live else "dry_run",
        "version": get_build_version(),
        **res,
    }


def _print_setup_human(cfgs: dict[str, Any], target: str) -> None:
    print(f"# VeriPane MCP Configuration (transport={cfgs['transport']})")
    if cfgs.get("start_daemon_command"):
        print("\n## Start Local Loopback Daemon First:")
        print(cfgs["start_daemon_command"])

    targets = (
        ["claude_code", "codex", "cursor", "antigravity"]
        if target == "all"
        else [target.replace("-", "_")]
    )
    for t in targets:
        block = cfgs.get(t)
        if not block:
            continue
        print(f"\n## {t.replace('_', ' ').title()} ({block['config_file']})")
        if "cli" in block:
            print(f"# One-line CLI:\n{block['cli']}\n")
        if "snippet_toml" in block:
            print(block["snippet_toml"].rstrip())
        elif "snippet" in block:
            print(json.dumps(block["snippet"], ensure_ascii=False, indent=2))


def main(argv: list[str] | None = None) -> int:
    for _stream in (sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "mcp":
        from veripane_brain.mcp_server import main as mcp_main

        return mcp_main(raw_argv[1:])

    parser = argparse.ArgumentParser(
        prog="veripane",
        description="VeriPane Windows Computer-Use Agent - doctor, bench, one-click MCP setup & server",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_doc = sub.add_parser("doctor", help="Check Windows capture, UIA, SAC codec, models & MCP readiness")
    p_doc.add_argument("--json", action="store_true", help="Output JSON")

    p_setup = sub.add_parser("setup", help="Generate copy-paste MCP config snippets")
    p_setup.add_argument(
        "--target",
        choices=["all", "claude-code", "codex", "cursor", "antigravity"],
        default="all",
    )
    p_setup.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio")
    p_setup.add_argument("--dry-run", action="store_true", help="Generate safe dry-run config (omits --live)")
    p_setup.add_argument("--portable", action="store_true", help="Target dist/veripane-portable.pyz if built")
    p_setup.add_argument("--http-port", type=int, default=18766)
    p_setup.add_argument("--json", action="store_true", help="Output raw JSON")

    p_bench = sub.add_parser("bench", help="Run real Windows capture/click/estop/app benchmarks")
    p_bench.add_argument("--json", action="store_true")
    p_bench.add_argument("--micro-only", action="store_true")
    p_bench.add_argument("--output", default=None)
    p_bench.add_argument("-n", "--runs", type=int, default=20)

    p_run = sub.add_parser(
        "run",
        help="Execute a declarative JSON action playbook (safe Dry-Run by default; pass --live for real input)",
    )
    p_run.add_argument("playbook", help="Path to playbook JSON file (or '-' to read JSON from stdin)")
    p_run.add_argument(
        "--live",
        action="store_true",
        help="Enable real Win32 SendInput execution (default: safe Dry-Run)",
    )
    p_run.add_argument("--session-id", default="", help="Optional Tier-1 session ID for guarded apps")
    p_run.add_argument(
        "--no-verify",
        action="store_true",
        help="Disable post-action visual verification on clicks/drags",
    )
    p_run.add_argument(
        "--trace-out",
        default=None,
        help="Optional path to export a self-contained offline HTML execution trace report",
    )
    p_run.add_argument(
        "--var",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Repeatable template variable override for {{KEY}} placeholders inside playbooks",
    )
    p_run.add_argument("--json", action="store_true", help="Output structured JSON report")

    p_rep = sub.add_parser(
        "audit-replay",
        help="Inspect JSONL audit logs, export offline HTML playback timeline, or extract safe replay playbook",
    )
    p_rep.add_argument(
        "audit_log",
        nargs="?",
        default=None,
        help="Path to mcp_audit.jsonl (defaults to <repo>/logs/mcp_audit.jsonl)",
    )
    p_rep.add_argument("--last", type=int, default=200, help="Max recent entries to load (default: 200)")
    p_rep.add_argument("--session-id", default="", help="Optional filter by session/grant ID")
    p_rep.add_argument("--tool", default="", help="Optional filter by tool name")
    p_rep.add_argument("--html", dest="html_out", default=None, help="Export offline interactive HTML audit timeline")
    p_rep.add_argument(
        "--export-playbook",
        dest="playbook_out",
        default=None,
        help="Export safe executed actions to a reproducible Dry-Run JSON playbook",
    )
    p_rep.add_argument("--json", action="store_true", help="Output structured JSON summary")

    p_rec = sub.add_parser(
        "record",
        help="Record live desktop actions into a zero-coordinate, privacy-redacted VeriPane JSON playbook (stop with F8 or double-Esc)",
    )
    p_rec.add_argument("--out", required=True, help="Destination path for recorded JSON playbook")
    p_rec.add_argument("--duration", type=float, default=30.0, help="Max recording duration in seconds (default: 30)")
    p_rec.add_argument("--max-events", type=int, default=120, help="Max raw events to capture (default: 120)")
    p_rec.add_argument("--name", default="recorded_flow", help="Playbook name metadata")
    p_rec.add_argument(
        "--include-injected",
        action="store_true",
        help="Also capture software-injected events (default: capture human hardware input only)",
    )
    p_rec.add_argument("--json", action="store_true", help="Output structured JSON summary")

    p_val = sub.add_parser(
        "validate",
        help="Offline static preflight linter for VeriPane JSON playbooks (validates all 28 primitives, {{var}} placeholders, hardcoded secrets, and Tier-2/3 safety risks)",
    )
    p_val.add_argument("playbook", help="Path to JSON playbook file")
    p_val.add_argument(
        "--var",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Optional variable override for {{KEY}} placeholder validation",
    )
    p_val.add_argument(
        "--strict",
        action="store_true",
        help="Treat Tier-2 safety warnings as errors (non-zero exit code)",
    )
    p_val.add_argument("--json", action="store_true", help="Output structured JSON lint report")

    p_win = sub.add_parser(
        "windows",
        help="List open Windows desktop windows with multi-monitor geometry and automatic Tier-3 privacy redaction",
    )
    p_win.add_argument("--process", default="", help="Filter by process name or friendly alias (e.g. notepad, edge, msinfo32)")
    p_win.add_argument("--title", default="", help="Filter by public window title substring")
    p_win.add_argument("--no-minimized", action="store_true", help="Exclude minimized windows")
    p_win.add_argument("--monitor", type=int, default=None, help="Filter by zero-based monitor index")
    p_win.add_argument("--max", type=int, default=40, help="Maximum windows to return (1..100, default: 40)")
    p_win.add_argument("--json", action="store_true", help="Output structured JSON window inventory")

    p_ins = sub.add_parser(
        "inspect",
        help="Inspect the live foreground window and its interactive COM UIA control tree (auto-redacts Tier-3 privacy windows)",
    )
    p_ins.add_argument("--type", dest="control_type", default="", help="Optional UIA control type filter (e.g. Button, Edit, MenuItem, CheckBox)")
    p_ins.add_argument("--max", type=int, default=40, help="Maximum UIA controls to return (1..150, default: 40)")
    p_ins.add_argument("--json", action="store_true", help="Output structured JSON control inventory")

    p_mcp = sub.add_parser("mcp", help="Launch VeriPane MCP server (forwards remaining args)")
    p_mcp.add_argument("mcp_args", nargs=argparse.REMAINDER)

    args = parser.parse_args(argv)

    if args.cmd == "doctor":
        rep = run_doctor()
        if args.json:
            print(json.dumps(rep, ensure_ascii=False, indent=2))
        else:
            print(f"VeriPane Doctor ({rep['version']}) — ok={rep['ok']}")
            for c in rep["checks"]:
                mark = "PASS" if c["ok"] else "FAIL"
                print(f"  [{mark}] {c['name']}: {c['detail']}")
        return 0 if rep["ok"] else 1

    if args.cmd == "setup":
        cfgs = generate_mcp_configs(
            transport=args.transport,
            live=not args.dry_run,
            portable=args.portable,
            http_port=args.http_port,
        )
        if args.json:
            print(json.dumps(cfgs, ensure_ascii=False, indent=2))
        else:
            _print_setup_human(cfgs, args.target)
        return 0

    if args.cmd == "bench":
        from veripane_brain.bench import main as bench_main

        b_args: list[str] = ["-n", str(args.runs)]
        if args.json:
            b_args.append("--json")
        if args.micro_only:
            b_args.append("--micro-only")
        if args.output:
            b_args.extend(["--output", args.output])
        return bench_main(b_args)

    if args.cmd == "run":
        try:
            cli_vars = parse_cli_vars(args.var)
            pb = load_playbook_payload(args.playbook, cli_vars=cli_vars)
            rep = asyncio.run(
                run_playbook_async(
                    pb,
                    live=bool(args.live),
                    session_id=str(args.session_id or ""),
                    verify_after=False if args.no_verify else None,
                )
            )
            rep["resolved_vars_count"] = int(pb.get("resolved_vars_count", 0))
        except Exception as exc:
            err_msg = str(exc)
            err_code = (
                "unresolved_playbook_var"
                if "Unresolved playbook variable" in err_msg
                else "playbook_load_error"
            )
            err_rep = {
                "ok": False,
                "status": "invalid_playbook",
                "error_code": err_code,
                "mode": "live" if args.live else "dry_run",
                "version": get_build_version(),
                "reason": err_msg,
            }
            if args.json:
                print(json.dumps(err_rep, ensure_ascii=False, indent=2))
            else:
                print(f"VeriPane Run [FAIL]: {exc}", file=sys.stderr)
            return 1

        if args.trace_out:
            from veripane_brain.trace_report import write_trace_report

            trace_p = write_trace_report(
                args.trace_out,
                str(rep.get("playbook") or args.playbook),
                rep,
                live=bool(args.live),
            )
            rep["trace_report_path"] = str(trace_p)

        if args.json:
            print(json.dumps(rep, ensure_ascii=False, indent=2))
        else:
            mark = "PASS" if rep.get("ok") else "FAIL"
            print(
                f"VeriPane Run [{mark}] ({rep['playbook']}, mode={rep['mode']}, "
                f"{rep.get('executed_count', 0)}/{rep.get('requested_count', 0)} steps, "
                f"{rep.get('duration_ms', 0)} ms)"
            )
            if rep.get("trace_report_path"):
                print(f"  trace: {rep['trace_report_path']}")
            if rep.get("reason"):
                print(f"  reason: {rep['reason']}")
        return 0 if rep.get("ok") else 1

    if args.cmd == "audit-replay":
        from veripane_brain.audit_replay import (
            export_replay_playbook,
            load_audit_entries,
            summarize_audit_entries,
            write_audit_replay_html,
        )

        log_path = Path(args.audit_log) if args.audit_log else (_find_repo_root() / "logs" / "mcp_audit.jsonl")
        try:
            entries = load_audit_entries(
                log_path,
                limit=args.last,
                session_id=str(args.session_id or ""),
                tool_filter=str(args.tool or ""),
            )
        except Exception as exc:
            err_rep = {
                "ok": False,
                "error_code": "audit_log_load_error",
                "audit_log": str(log_path),
                "reason": str(exc),
            }
            if args.json:
                print(json.dumps(err_rep, ensure_ascii=False, indent=2))
            else:
                print(f"VeriPane Audit-Replay [FAIL]: {exc}", file=sys.stderr)
            return 1

        summary = summarize_audit_entries(entries)
        rep: dict[str, Any] = {
            "ok": True,
            "version": get_build_version(),
            "audit_log": str(log_path),
            "summary": summary,
        }
        if args.html_out:
            hp = write_audit_replay_html(args.html_out, entries)
            rep["html_report_path"] = str(hp)
            rep["html_size_bytes"] = hp.stat().st_size
        if args.playbook_out:
            pb = export_replay_playbook(entries)
            pp = Path(args.playbook_out)
            pp.parent.mkdir(parents=True, exist_ok=True)
            pp.write_text(json.dumps(pb, ensure_ascii=False, indent=2), encoding="utf-8")
            rep["exported_playbook_path"] = str(pp)
            rep["exported_action_count"] = pb["exported_action_count"]
            rep["skipped_blocked_or_unsafe_steps"] = pb["skipped_blocked_or_unsafe_steps"]

        if args.json:
            print(json.dumps(rep, ensure_ascii=False, indent=2))
        else:
            print(
                f"VeriPane Audit-Replay ({summary['total_events']} events: "
                f"{summary['ok_count']} ok, {summary['blocked_or_failed_count']} blocked/failed, "
                f"{summary['estop_count']} E-Stops, {summary['undo_events']} undos)"
            )
            if rep.get("html_report_path"):
                print(f"  html: {rep['html_report_path']}")
            if rep.get("exported_playbook_path"):
                print(f"  playbook: {rep['exported_playbook_path']} ({rep['exported_action_count']} safe actions)")
        return 0

    if args.cmd == "record":
        from veripane_brain.recorder import record_live_session

        res = record_live_session(
            duration_sec=max(0.2, min(600.0, float(args.duration))),
            max_events=max(1, min(2000, int(args.max_events))),
            output_path=args.out,
            name=str(args.name or "recorded_flow"),
            include_injected=bool(args.include_injected),
        )
        summary = res.to_summary_dict()
        if args.json:
            print(json.dumps(summary, ensure_ascii=False, indent=2))
        else:
            print(
                f"VeriPane Record ({res.stop_reason}, {res.duration_sec}s): "
                f"{res.emitted_action_count} actions ({res.semantic_upgrade_count} semantic zero-coord upgrades, "
                f"{res.redacted_event_count} Tier-3 redacted, {res.parameterized_secret_count} secrets parameterized) -> {res.output_path}"
            )
        return 0 if res.ok else 1

    if args.cmd == "validate":
        from veripane_brain.playbook_linter import validate_playbook_file

        try:
            cli_vars = parse_cli_vars(args.var)
        except Exception as exc:
            err = {"ok": False, "error_code": "invalid_var", "reason": str(exc)}
            if args.json:
                print(json.dumps(err, ensure_ascii=False, indent=2))
            else:
                print(f"VeriPane Validate [FAIL]: {exc}", file=sys.stderr)
            return 1
        rep = validate_playbook_file(args.playbook, cli_vars=cli_vars, strict=bool(args.strict))
        if args.json:
            print(json.dumps(rep, ensure_ascii=False, indent=2))
        else:
            mark = "PASS" if rep.get("ok") else "FAIL"
            print(
                f"VeriPane Validate [{mark}] ({rep.get('playbook', args.playbook)}, "
                f"{rep.get('action_count', 0)} actions, semantic={int(round(rep.get('semantic_ratio', 0.0) * 100))}%, "
                f"{rep.get('error_count', 0)} errors, {rep.get('warning_count', 0)} warnings, {rep.get('elapsed_ms', 0)} ms)"
            )
            for e in rep.get("errors", []):
                print(f"  [ERROR] {e.get('code')}: {e.get('message')}")
            for w in rep.get("warnings", []):
                print(f"  [WARN]  {w.get('code')}: {w.get('message')}")
        return 0 if rep.get("ok") else 1

    if args.cmd == "windows":
        from veripane_brain import __version__
        from veripane_brain.config import SafetyConfig
        from veripane_brain.gatekeeper import PreActionGatekeeper
        from veripane_brain.window_manager import (
            ReadWindowListSpec,
            filter_window_entries,
            list_desktop_windows,
        )

        t_w0 = time.perf_counter()
        gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
        raw_wins = list_desktop_windows(None, gatekeeper=gk, max_windows=max(int(args.max), 60))
        wspec = ReadWindowListSpec(
            process_name=str(args.process or "").strip(),
            title_contains=str(args.title or "").strip(),
            include_minimized=not bool(args.no_minimized),
            monitor_index=args.monitor,
            max_windows=max(1, min(100, int(args.max))),
        )
        filtered = filter_window_entries(raw_wins, wspec)
        pub = [w.to_public_dict() for w in filtered]
        red_cnt = sum(1 for w in filtered if w.blocked_tier3)
        fg_h = next((int(w.hwnd) for w in raw_wins if w.is_foreground), 0)
        elapsed_w = round((time.perf_counter() - t_w0) * 1000.0, 1)
        payload = {
            "ok": True,
            "version": __version__,
            "window_count": len(pub),
            "redacted_count": red_cnt,
            "foreground_hwnd": fg_h,
            "elapsed_ms": elapsed_w,
            "windows": pub,
        }
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(f"VeriPane Windows ({len(pub)} open, {red_cnt} Tier-3 redacted, {elapsed_w} ms):")
            for w in pub:
                fg_tag = "*" if w["is_foreground"] else " "
                min_tag = " [MIN]" if w["is_minimized"] else ""
                print(
                    f"  {fg_tag} hwnd={w['hwnd']} mon#{w['monitor_index']} {w['process_name']} — "
                    f"{w['window_title']}{min_tag}"
                )
        return 0

    if args.cmd == "inspect":
        from veripane_brain import __version__
        from veripane_brain.auth import AuthTier
        from veripane_brain.clipboard_ops import contains_sensitive_secret
        from veripane_brain.config import SafetyConfig
        from veripane_brain.gatekeeper import PreActionGatekeeper
        from veripane_brain.protocol import ClickAction, ForegroundWindowInfo
        from veripane_core_py.dpi import query_monitors
        from veripane_core_py.uia import capture_uia_snapshot

        t_i0 = time.perf_counter()
        max_el = max(1, min(150, int(args.max)))
        ct_filter = str(args.control_type or "").strip().lower()
        mons = query_monitors()
        mon = mons[0] if mons else None
        fg_raw, els_raw = capture_uia_snapshot(mon, max_elements=max(max_el, 80)) if mon is not None else (None, [])

        gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
        redacted_tier3 = False
        fg_dict: dict[str, Any] = {}
        if fg_raw is not None:
            fg_info = ForegroundWindowInfo(
                hwnd=int(fg_raw.hwnd),
                pid=int(fg_raw.pid),
                process_name=str(fg_raw.process_name or ""),
                window_title=str(fg_raw.window_title or ""),
            )
            dec = gk.evaluate(action=ClickAction(x=500, y=500), foreground=fg_info)
            redacted_tier3 = dec.tier == AuthTier.TIER_3_NEVER_TOUCH
            fg_dict = {
                "hwnd": fg_info.hwnd,
                "pid": fg_info.pid,
                "process_name": fg_info.process_name,
                "window_title": "[REDACTED Tier-3 Window]" if redacted_tier3 else fg_info.window_title,
                "redacted_tier3": redacted_tier3,
            }

        pub_els: list[dict[str, Any]] = []
        if not redacted_tier3:
            for el in els_raw:
                ct_name = str(getattr(el, "control_type", "") or "")
                if ct_filter and ct_name.lower() != ct_filter:
                    continue
                x1, y1, x2, y2 = getattr(el, "bbox_norm", (0, 0, 0, 0))
                val_raw = str(getattr(el, "value", "") or "")
                is_pwd = ct_name.lower() == "passwordbox"
                val_pub = "[REDACTED]" if (is_pwd or (val_raw and contains_sensitive_secret(val_raw))) else val_raw
                item_d: dict[str, Any] = {
                    "index": len(pub_els),
                    "name": str(getattr(el, "name", "") or ""),
                    "control_type": ct_name,
                    "automation_id": str(getattr(el, "automation_id", "") or ""),
                    "bbox_norm": [int(x1), int(y1), int(x2), int(y2)],
                    "center_norm": [(int(x1) + int(x2)) // 2, (int(y1) + int(y2)) // 2],
                    "is_enabled": bool(getattr(el, "is_enabled", True)),
                }
                if val_pub:
                    item_d["value"] = val_pub
                pub_els.append(item_d)
                if len(pub_els) >= max_el:
                    break

        elapsed_i = round((time.perf_counter() - t_i0) * 1000.0, 1)
        payload = {
            "ok": True,
            "version": __version__,
            "foreground": fg_dict,
            "redacted_tier3": redacted_tier3,
            "element_count": len(pub_els),
            "elapsed_ms": elapsed_i,
            "elements": pub_els,
        }
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            fg_lbl = f"{fg_dict.get('process_name', 'unknown')} — {fg_dict.get('window_title', '')}" if fg_dict else "none"
            print(f"VeriPane Inspect ({len(pub_els)} controls, {elapsed_i} ms) | Foreground: {fg_lbl}")
            for it in pub_els:
                dis = "" if it["is_enabled"] else " [DISABLED]"
                aid = f" aid={it['automation_id']!r}" if it["automation_id"] else ""
                print(
                    f"  [{it['index']:02d}] {it['control_type']}{aid} name={it['name']!r} "
                    f"center={it['center_norm']}{dis}"
                )
        return 0

    if args.cmd == "mcp":
        from veripane_brain.mcp_server import main as mcp_main

        return mcp_main(args.mcp_args)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
