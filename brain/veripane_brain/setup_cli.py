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
        from veripane_core_py.capture import ScreenCapturer
        from veripane_core_py.dpi import init_dpi_awareness, query_monitors

        dpi_ok = init_dpi_awareness()
        mon = query_monitors()[0]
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
                "monitor": f"{mon.width}x{mon.height}@{mon.dpi_x}dpi",
                "backend": backend,
                "sample_capture_ms": cap_ms,
                "detail": f"{backend}: {mon.width}x{mon.height} -> {pkt.encoded_width}x{pkt.encoded_height} in {cap_ms}ms"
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


def load_playbook_payload(source: str) -> dict[str, Any]:
    """Loads a JSON action playbook from a file path or '-' (stdin)."""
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

    if isinstance(parsed, list):
        return {
            "name": default_name,
            "actions": parsed,
            "expect": None,
            "target_text": "",
            "verify_after": True,
        }
    if isinstance(parsed, dict):
        actions = parsed.get("actions")
        if not isinstance(actions, list):
            raise ValueError(f"Playbook object ({default_name}) must contain an 'actions' list")
        return {
            "name": str(parsed.get("name") or default_name),
            "actions": actions,
            "expect": parsed.get("expect"),
            "target_text": str(parsed.get("target_text") or ""),
            "verify_after": bool(parsed.get("verify_after", True)),
        }
    raise ValueError(f"Playbook ({default_name}) must be a JSON object or action list")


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
    p_run.add_argument("--json", action="store_true", help="Output structured JSON report")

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
            pb = load_playbook_payload(args.playbook)
            rep = asyncio.run(
                run_playbook_async(
                    pb,
                    live=bool(args.live),
                    session_id=str(args.session_id or ""),
                    verify_after=False if args.no_verify else None,
                )
            )
        except Exception as exc:
            err_rep = {
                "ok": False,
                "status": "invalid_playbook",
                "error_code": "playbook_load_error",
                "mode": "live" if args.live else "dry_run",
                "version": get_build_version(),
                "reason": str(exc),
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

    if args.cmd == "mcp":
        from veripane_brain.mcp_server import main as mcp_main

        return mcp_main(args.mcp_args)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
