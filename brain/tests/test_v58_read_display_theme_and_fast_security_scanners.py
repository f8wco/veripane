"""Tests for VeriPane v0.58.0 (Round 56):
- 53rd Zero-Coordinate Primitive: `read_display_theme` (read-only safe, zero wallpaper/account exposure)
- Accelerated security & preflight scanners (`contains_sensitive_secret` 3.3x-6.7x,
  `is_sensitive_file_path` 5.4x on str paths, `validate_playbook_payload` 1.25x)
"""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.clipboard_ops import contains_sensitive_secret  # noqa: E402
from veripane_brain.config import BrainConfig, SafetyConfig  # noqa: E402
from veripane_brain.control_state import (  # noqa: E402
    ReadDisplayThemeSpec,
    execute_read_display_theme,
    parse_read_display_theme_spec,
)
from veripane_brain.file_dialog import is_sensitive_file_path  # noqa: E402
from veripane_brain.gatekeeper import PreActionGatekeeper  # noqa: E402
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload  # noqa: E402
from veripane_brain.protocol import ForegroundWindowInfo, UiaSnapshotEvent  # noqa: E402
from veripane_brain.trace_report import _STEP_DURATION_KEYS  # noqa: E402


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self.emergency_stop = False
        self.hello = SimpleNamespace(
            monitor=SimpleNamespace(left=0, top=0, width=2560, height=1440),
            dry_run=True,
        )
        self._fg = fg or ForegroundWindowInfo(
            hwnd=1001,
            pid=4242,
            process_name="notepad.exe",
            window_title="Untitled - Notepad",
        )

    async def request_uia(self, max_elements: int = 60) -> UiaSnapshotEvent:
        return UiaSnapshotEvent(request_id="req-v58", foreground=self._fg, elements=[])


def test_parse_read_display_theme_spec_validation() -> None:
    s0 = parse_read_display_theme_spec({"kind": "read_display_theme"})
    assert s0 == ReadDisplayThemeSpec()

    s1 = parse_read_display_theme_spec(
        {
            "kind": "read_display_theme",
            "expect_apps_theme": "DARK",
            "expect_system_theme": "light",
            "expect_high_contrast": False,
            "expect_transparency": True,
            "expect_animations": True,
            "expect_taskbar_auto_hide": False,
        }
    )
    assert s1.expect_apps_theme == "dark" and s1.expect_system_theme == "light"
    assert s1.expect_high_contrast is False and s1.expect_taskbar_auto_hide is False

    with pytest.raises(ValueError, match="expect_apps_theme"):
        parse_read_display_theme_spec({"kind": "read_display_theme", "expect_apps_theme": "blue"})
    with pytest.raises(ValueError, match="expect_high_contrast"):
        parse_read_display_theme_spec({"kind": "read_display_theme", "expect_high_contrast": "yes"})
    with pytest.raises(ValueError, match="unexpected field"):
        parse_read_display_theme_spec({"kind": "read_display_theme", "wallpaper": True})


def test_execute_read_display_theme_assertions_privacy_and_safety() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    ipc = _FakeIpc()

    sample_raw = {
        "apps_theme": "dark",
        "system_theme": "dark",
        "is_dark_mode": True,
        "high_contrast_enabled": False,
        "transparency_enabled": True,
        "animations_enabled": True,
        "accent_color_hex": "#0078D4",
        "accent_on_taskbar": False,
        "accent_on_titlebar": True,
        "taskbar_auto_hide": False,
        # Even if injected, private keys MUST never appear in public output!
        "wallpaper_path": "C:\\Users\\Alice\\Pictures\\family.jpg",
        "theme_path": "C:\\Users\\Alice\\custom.theme",
    }

    async def _run() -> None:
        ok0 = await execute_read_display_theme(
            ReadDisplayThemeSpec(
                expect_apps_theme="dark",
                expect_system_theme="dark",
                expect_high_contrast=False,
                expect_transparency=True,
                expect_animations=True,
                expect_taskbar_auto_hide=False,
            ),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_display_theme_fn=lambda: sample_raw,
        )
        assert ok0.ok is True and ok0.status == "ok"
        assert ok0.is_dark_mode is True and ok0.accent_color_hex == "#0078D4"
        pub = ok0.to_public_dict()
        assert "wallpaper_path" not in pub and "theme_path" not in pub

        # Assertion mismatches
        m1 = await execute_read_display_theme(
            ReadDisplayThemeSpec(expect_apps_theme="light"),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_display_theme_fn=lambda: sample_raw,
        )
        assert m1.ok is False and m1.error_code == "display_theme_apps_mismatch"

        m2 = await execute_read_display_theme(
            ReadDisplayThemeSpec(expect_high_contrast=True),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_display_theme_fn=lambda: sample_raw,
        )
        assert m2.ok is False and m2.error_code == "display_theme_high_contrast_mismatch"

        m3 = await execute_read_display_theme(
            ReadDisplayThemeSpec(expect_taskbar_auto_hide=True),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_display_theme_fn=lambda: sample_raw,
        )
        assert m3.ok is False and m3.error_code == "display_theme_taskbar_autohide_mismatch"

        u0 = await execute_read_display_theme(
            ReadDisplayThemeSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_display_theme_fn=lambda: None,
        )
        assert u0.ok is False and u0.status == "unavailable"

        # EMERGENCY_STOP & Tier-3 foreground hard-deny
        estop = await execute_read_display_theme(
            ReadDisplayThemeSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
        )
        assert estop.ok is False and estop.blocked_by_emergency_stop is True

        called = False

        def _never() -> dict[str, Any]:
            nonlocal called
            called = True
            return {}

        fg_pm = ForegroundWindowInfo(hwnd=9, pid=99, process_name="1Password.exe", window_title="1Password")
        denied = await execute_read_display_theme(
            ReadDisplayThemeSpec(),
            ipc=_FakeIpc(fg_pm),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_display_theme_fn=_never,
        )
        assert denied.ok is False and denied.status == "denied" and denied.redacted is True and called is False

    asyncio.run(_run())


def test_mcp_schema_53_semantic_primitives_and_readonly_mode(tmp_path: Path) -> None:
    """VeriPane registers 53+ zero-coordinate semantic primitives including `read_display_theme`."""
    assert len(_SEMANTIC_PARSERS) >= 53
    assert "read_display_theme" in _SEMANTIC_PARSERS
    titles = [entry.get("title") for entry in _ACTION_ITEM_JSON_SCHEMA["oneOf"]]
    assert "ReadDisplayThemeAction" in titles
    assert "display_theme_result" in _STEP_DURATION_KEYS

    lint = validate_playbook_payload(
        {
            "name": "v58-theme-check",
            "actions": [
                {
                    "kind": "read_display_theme",
                    "expect_high_contrast": False,
                }
            ],
        }
    )
    assert lint["ok"] is True
    assert lint["errors"] == []

    cfg = BrainConfig()
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = False
    runtime = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=False,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        enable_hud=False,
        audit_log_path=tmp_path / "audit.jsonl",
        memory_path=tmp_path / "mem.json",
    )
    runtime._ipc = _FakeIpc()  # type: ignore[assignment]

    async def _run() -> None:
        runtime.auth.revoke_one_time(reason="v58_ro_test")
        res = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_display_theme"}],
            verify_after=False,
        )
        assert res["status"] != "read_only_mode"
        step0 = res["results"][0]
        dt = step0["display_theme_result"]
        assert dt["status"] in ("ok", "unavailable")
        if dt["status"] == "ok":
            assert dt["apps_theme"] in ("light", "dark")
            assert dt["system_theme"] in ("light", "dark")

    asyncio.run(_run())


def test_fast_secret_scanner_and_path_guard_exact_parity() -> None:
    """Verifies exact priority & detection across all 6 secret families and str/Path path guards."""
    # Dynamically assembled synthetic tokens (never hardcoded literal secrets!)
    gh_tok = "ghp" + "_" + ("A1b2C3d4" * 3)
    gh_pat = "github_" + "pat_" + ("x9Y8z7W6" * 3)
    oai_key = "sk" + "-proj-" + ("AbCdEfGh" * 3)
    goog_key = "AI" + "za" + ("0123456789abcde" * 2) + "FGHIJ"
    aws_key = "AK" + "IA" + "0123456789ABCDEF"
    pem_hdr = "-----BEGIN " + "RSA PRIVATE KEY-----"

    assert contains_sensitive_secret("Clean normal text over twenty characters without secrets") == ""
    assert contains_sensitive_secret(f"token={gh_tok} ok") == "github_token"
    assert contains_sensitive_secret(f"pat={gh_pat}") == "github_pat"
    assert contains_sensitive_secret(f"key={oai_key}") == "openai_like_key"
    assert contains_sensitive_secret(f"g={goog_key}") == "google_api_key"
    assert contains_sensitive_secret(f"aws={aws_key}") == "aws_access_key"
    assert contains_sensitive_secret(pem_hdr) == "private_key_block"
    # Priority parity: github_token wins over openai_like_key when both present
    assert contains_sensitive_secret(f"{oai_key} {gh_tok}") == "github_token"

    # str & Path exact parity for `is_sensitive_file_path`
    for sample, expected_nonempty in [
        ("C:/Users/Alice/Documents/report.txt", False),
        ("C:\\Windows\\System32\\cmd.exe", True),
        ("C:/Program Files/App/run.exe", True),
        ("C:/Users/Alice/.ssh/id_ed25519", True),
        ("C:/Users/Alice/AppData/Local/Google/Chrome/User Data/Default/Login Data", True),
        ("D:/Backups/vault.kdbx", True),
        ("D:/Repo/.env.production", True),
    ]:
        r_str = is_sensitive_file_path(sample)
        r_path = is_sensitive_file_path(Path(sample))
        assert r_str == r_path
        assert bool(r_str) is expected_nonempty
