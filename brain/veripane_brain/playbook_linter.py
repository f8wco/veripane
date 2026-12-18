"""Offline Static Playbook Preflight Linter (`veripane validate <playbook.json>`).

Validates declarative VeriPane JSON playbooks in < 5 ms with ZERO desktop side-effects:
- Verifies JSON syntax, top-level schema, and `{{var}}` placeholder resolution (`--var KEY=VALUE` + `"vars"`).
- Validates every action against all 20 zero-coordinate semantic primitive schemas AND low-level `ACTION_ADAPTER`.
- Scans every string value in the playbook for hardcoded API keys / private keys / tokens (`secret_leak` error).
- Statically flags Tier-3 forbidden targets (`regedit`, `taskmgr`, `1password`, `.ssh`, `.secrets`, `System32`)
  as hard errors, and Tier-2 high-risk steps (`powershell`, `file_dialog(overwrite=True)`, dangerous
  `context_menu` items like `删除`/`Delete`, `Shift+Delete`) as structured warnings (failing under `--strict`).
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Any

from veripane_brain.auth import AuthTier
from veripane_brain.clipboard_ops import contains_sensitive_secret, parse_clipboard_ops_spec
from veripane_brain.config import SafetyConfig
from veripane_brain.context_menu import parse_context_menu_spec
from veripane_brain.file_dialog import is_sensitive_file_path, parse_file_dialog_spec
from veripane_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from veripane_brain.protocol import ACTION_ADAPTER, ClickAction, ForegroundWindowInfo
from veripane_brain.slider_control import parse_set_slider_spec
from veripane_brain.tab_control import parse_select_tab_spec
from veripane_brain.table_reader import parse_read_table_spec
from veripane_brain.control_invoke import parse_invoke_control_spec
from veripane_brain.control_state import parse_read_control_state_spec
from veripane_brain.form_filler import parse_fill_form_spec
from veripane_brain.menu_bar import parse_menu_bar_spec
from veripane_brain.tree_control import parse_expand_tree_spec
from veripane_brain.text_grounding import (
    parse_click_text_spec,
    parse_drag_text_spec,
    parse_hover_text_spec,
    parse_read_text_spec,
    parse_scroll_until_spec,
    parse_select_option_spec,
    parse_set_toggle_spec,
    parse_type_into_spec,
)
from veripane_brain.wait_conditions import parse_assert_screen_spec, parse_wait_until_spec
from veripane_brain.window_manager import (
    parse_close_window_spec,
    parse_focus_window_spec,
    parse_launch_app_spec,
    parse_read_window_list_spec,
    parse_window_arrange_spec,
    resolve_launch_target,
)

_PLACEHOLDER_RX = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_-]*)\s*\}\}")

_SEMANTIC_PARSERS: dict[str, Any] = {
    "launch_app": parse_launch_app_spec,
    "focus_window": parse_focus_window_spec,
    "window_arrange": parse_window_arrange_spec,
    "close_window": parse_close_window_spec,
    "clipboard_ops": parse_clipboard_ops_spec,
    "file_dialog": parse_file_dialog_spec,
    "read_table": parse_read_table_spec,
    "context_menu": parse_context_menu_spec,
    "set_slider": parse_set_slider_spec,
    "select_tab": parse_select_tab_spec,
    "expand_tree": parse_expand_tree_spec,
    "invoke_menu_bar": parse_menu_bar_spec,
    "read_control_state": parse_read_control_state_spec,
    "fill_form": parse_fill_form_spec,
    "read_window_list": parse_read_window_list_spec,
    "invoke_control": parse_invoke_control_spec,
    "scroll_until": parse_scroll_until_spec,
    "click_text": parse_click_text_spec,
    "hover_text": parse_hover_text_spec,
    "drag_text": parse_drag_text_spec,
    "set_toggle": parse_set_toggle_spec,
    "select_option": parse_select_option_spec,
    "type_into": parse_type_into_spec,
    "wait_until": parse_wait_until_spec,
    "assert_screen": parse_assert_screen_spec,
    "read_text": parse_read_text_spec,
}


def _collect_strings(obj: Any, path: str = "") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(obj, str):
        found.append((path, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            found.extend(_collect_strings(v, f"{path}.{k}" if path else str(k)))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            found.extend(_collect_strings(item, f"{path}[{i}]"))
    return found


def _substitute_vars_lenient(obj: Any, merged_vars: dict[str, str]) -> tuple[Any, list[str]]:
    unresolved: list[str] = []

    def _walk(v: Any) -> Any:
        if isinstance(v, str):
            def _rep(m: re.Match[str]) -> str:
                name = m.group(1)
                if name in merged_vars:
                    return merged_vars[name]
                if name not in unresolved:
                    unresolved.append(name)
                return m.group(0)

            return _PLACEHOLDER_RX.sub(_rep, v)
        if isinstance(v, dict):
            return {k: _walk(val) for k, val in v.items()}
        if isinstance(v, list):
            return [_walk(item) for item in v]
        return v

    return (_walk(obj), unresolved)


def validate_playbook_payload(
    raw_payload: Any,
    *,
    cli_vars: dict[str, str] | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Statically validates a decoded playbook dict/list with zero desktop side-effects."""
    t0 = time.perf_counter()
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []

    if isinstance(raw_payload, list):
        pb_name = "<anonymous>"
        pb_vars: dict[str, str] = {}
        raw_actions = raw_payload
    elif isinstance(raw_payload, dict):
        pb_name = str(raw_payload.get("name") or "<unnamed>")
        raw_vars = raw_payload.get("vars") or {}
        if not isinstance(raw_vars, dict):
            errors.append({"step": 0, "code": "invalid_vars", "message": "Top-level 'vars' must be a JSON object"})
            pb_vars = {}
        else:
            pb_vars = {str(k): str(v) for k, v in raw_vars.items()}
        raw_actions = raw_payload.get("actions")
        if not isinstance(raw_actions, list):
            errors.append({"step": 0, "code": "missing_actions", "message": "Playbook must contain a non-empty 'actions' list"})
            raw_actions = []
    else:
        errors.append({"step": 0, "code": "invalid_root", "message": "Playbook root must be a JSON object or action array"})
        raw_actions = []
        pb_name = "<invalid>"
        pb_vars = {}

    if not raw_actions and not errors:
        errors.append({"step": 0, "code": "empty_actions", "message": "Playbook 'actions' list cannot be empty"})

    merged_vars = dict(pb_vars)
    if cli_vars:
        merged_vars.update(cli_vars)

    resolved_actions, unresolved_vars = _substitute_vars_lenient(raw_actions, merged_vars)
    if unresolved_vars:
        errors.append(
            {
                "step": 0,
                "code": "unresolved_vars",
                "vars": unresolved_vars,
                "message": f"Unresolved template variable(s): {', '.join(unresolved_vars)} (pass --var KEY=VALUE or add under 'vars')",
            }
        )

    # Check raw + resolved strings for hardcoded secrets / API keys / private keys!
    for fpath, sval in _collect_strings(raw_payload):
        if sval and contains_sensitive_secret(sval):
            errors.append(
                {
                    "step": 0,
                    "code": "hardcoded_secret",
                    "field": fpath,
                    "message": f"Hardcoded credential/API-key detected at '{fpath}' — parameterize via {{{{secret}}}} instead!",
                }
            )

    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    semantic_count = 0
    low_level_count = 0
    kind_counts: dict[str, int] = {}

    for idx, act in enumerate(resolved_actions if isinstance(resolved_actions, list) else []):
        step_no = idx + 1
        if not isinstance(act, dict):
            errors.append({"step": step_no, "code": "invalid_action", "message": f"actions[{idx}] must be an object"})
            continue
        kind = str(act.get("kind") or "")
        if not kind:
            errors.append({"step": step_no, "code": "missing_kind", "message": f"actions[{idx}] is missing 'kind'"})
            continue

        kind_counts[kind] = kind_counts.get(kind, 0) + 1
        parser_fn = _SEMANTIC_PARSERS.get(kind)
        parsed: Any = None
        if parser_fn is not None:
            semantic_count += 1
            try:
                parsed = parser_fn(act, index=idx)
            except Exception as exc:
                errors.append({"step": step_no, "kind": kind, "code": "schema_error", "message": str(exc)})
                continue
        else:
            low_level_count += 1
            try:
                parsed = ACTION_ADAPTER.validate_python(act)
            except Exception as exc:
                errors.append({"step": step_no, "kind": kind, "code": "schema_error", "message": str(exc)})
                continue

        # Static safety & Tier-2/3 risk audit!
        if kind == "launch_app":
            _exe, _mp, gk_proc = resolve_launch_target(parsed.app)
            dec = gk.evaluate(
                action=ClickAction(x=500, y=500),
                foreground=ForegroundWindowInfo(hwnd=0, pid=0, process_name=gk_proc, window_title=gk_proc),
            )
            if dec.tier == AuthTier.TIER_3_NEVER_TOUCH or dec.verdict == GateVerdict.DENY:
                errors.append(
                    {
                        "step": step_no,
                        "kind": kind,
                        "code": "tier3_blocked_target",
                        "message": f"Step {step_no} launches Tier-3 forbidden app '{parsed.app}': {dec.reason}",
                    }
                )
            elif dec.verdict == GateVerdict.REQUIRE_CONFIRMATION:
                warnings.append(
                    {
                        "step": step_no,
                        "kind": kind,
                        "code": "tier2_confirmation_required",
                        "message": f"Step {step_no} launches high-risk app '{parsed.app}' (requires local user confirmation)",
                    }
                )
        elif kind == "file_dialog":
            why = is_sensitive_file_path(Path(parsed.path))
            if why:
                errors.append(
                    {
                        "step": step_no,
                        "kind": kind,
                        "code": "tier3_sensitive_path",
                        "message": f"Step {step_no} targets Tier-3 blocked path: {why}",
                    }
                )
            elif parsed.mode == "save" and parsed.overwrite:
                warnings.append(
                    {
                        "step": step_no,
                        "kind": kind,
                        "code": "tier2_overwrite_warning",
                        "message": f"Step {step_no} has overwrite=True on '{parsed.path}' (triggers local confirmation if file exists)",
                    }
                )
        elif kind in ("context_menu", "invoke_menu_bar"):
            leaf = parsed.menu_path[-1]
            dec = gk.evaluate(
                action=ClickAction(x=500, y=500),
                foreground=ForegroundWindowInfo(hwnd=0, pid=0, process_name="app.exe", window_title="App"),
                target_text=leaf,
            )
            if dec.verdict == GateVerdict.REQUIRE_CONFIRMATION:
                warnings.append(
                    {
                        "step": step_no,
                        "kind": kind,
                        "code": "tier2_dangerous_menu_item",
                        "message": f"Step {step_no} selects dangerous menu item {leaf!r}: {dec.reason}",
                    }
                )
        elif kind == "fill_form":
            if parsed.submit_button:
                dec = gk.evaluate(
                    action=ClickAction(x=500, y=500),
                    foreground=ForegroundWindowInfo(hwnd=0, pid=0, process_name="app.exe", window_title="App"),
                    target_text=parsed.submit_button,
                )
                if dec.verdict == GateVerdict.REQUIRE_CONFIRMATION:
                    warnings.append(
                        {
                            "step": step_no,
                            "kind": kind,
                            "code": "tier2_dangerous_submit",
                            "message": f"Step {step_no} fill_form submit_button {parsed.submit_button!r} requires local confirmation: {dec.reason}",
                        }
                    )
        elif kind == "invoke_control":
            lbl = " ".join(p for p in (parsed.target, parsed.automation_id) if p).strip()
            if lbl:
                dec = gk.evaluate(
                    action=ClickAction(x=500, y=500),
                    foreground=ForegroundWindowInfo(hwnd=0, pid=0, process_name="app.exe", window_title="App"),
                    target_text=lbl,
                )
                if dec.verdict == GateVerdict.REQUIRE_CONFIRMATION:
                    warnings.append(
                        {
                            "step": step_no,
                            "kind": kind,
                            "code": "tier2_dangerous_invoke",
                            "message": f"Step {step_no} invoke_control target {lbl!r} requires local confirmation: {dec.reason}",
                        }
                    )
        elif kind == "hotkey":
            ks = {k.lower() for k in parsed.keys}
            if {"shift", "delete"}.issubset(ks) or {"shift", "del"}.issubset(ks):
                warnings.append(
                    {
                        "step": step_no,
                        "kind": kind,
                        "code": "tier2_dangerous_hotkey",
                        "message": f"Step {step_no} uses permanent-delete hotkey {parsed.keys}",
                    }
                )

    total = semantic_count + low_level_count
    ok = (len(errors) == 0) and (not strict or len(warnings) == 0)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "ok": ok,
        "strict": strict,
        "name": pb_name,
        "action_count": total,
        "semantic_action_count": semantic_count,
        "low_level_action_count": low_level_count,
        "semantic_ratio": round(semantic_count / max(1, total), 3) if total else 0.0,
        "kind_counts": kind_counts,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "errors": errors,
        "warnings": warnings,
        "elapsed_ms": elapsed_ms,
    }


def validate_playbook_file(
    path: str | Path,
    *,
    cli_vars: dict[str, str] | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        return {
            "ok": False,
            "strict": strict,
            "playbook": str(p),
            "error_count": 1,
            "warning_count": 0,
            "errors": [{"step": 0, "code": "file_not_found", "message": f"Playbook file not found: {p}"}],
            "warnings": [],
        }
    try:
        payload = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        return {
            "ok": False,
            "strict": strict,
            "playbook": str(p),
            "error_count": 1,
            "warning_count": 0,
            "errors": [{"step": 0, "code": "json_parse_error", "message": f"Invalid JSON: {exc}"}],
            "warnings": [],
        }
    res = validate_playbook_payload(payload, cli_vars=cli_vars, strict=strict)
    res["playbook"] = str(p)
    return res
