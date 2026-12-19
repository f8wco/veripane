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
from functools import lru_cache
from pathlib import Path
from typing import Any

from veripane_brain.auth import AuthTier
from veripane_brain.clipboard_ops import contains_sensitive_secret, parse_clipboard_ops_spec
from veripane_brain.config import SafetyConfig
from veripane_brain.context_menu import parse_context_menu_spec
from veripane_brain.file_dialog import is_sensitive_file_path, parse_file_dialog_spec
from veripane_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from veripane_brain.protocol import ACTION_ADAPTER, ACTION_VALIDATOR, ClickAction, ForegroundWindowInfo
from veripane_brain.slider_control import parse_set_slider_spec
from veripane_brain.tab_control import parse_select_tab_spec
from veripane_brain.table_reader import parse_read_table_spec
from veripane_brain.control_invoke import (
    parse_focus_control_spec,
    parse_invoke_control_spec,
    parse_scroll_control_spec,
    parse_select_list_item_spec,
    parse_set_value_spec,
)
from veripane_brain.control_state import (
    parse_read_accessibility_settings_spec,
    parse_read_active_dialog_spec,
    parse_read_active_menu_spec,
    parse_read_audio_state_spec,
    parse_read_caret_position_spec,
    parse_read_clipboard_meta_spec,
    parse_read_control_state_spec,
    parse_read_control_tree_spec,
    parse_read_cursor_state_spec,
    parse_read_default_apps_spec,
    parse_read_disk_space_spec,
    parse_read_display_hdr_and_nightlight_spec,
    parse_read_display_theme_spec,
    parse_read_focused_control_spec,
    parse_read_gpu_and_graphics_adapters_spec,
    parse_read_input_devices_spec,
    parse_read_keyboard_state_spec,
    parse_read_media_and_camera_privacy_spec,
    parse_read_network_state_spec,
    parse_read_notification_dnd_spec,
    parse_read_os_and_hardware_profile_spec,
    parse_read_pixel_color_spec,
    parse_read_power_profile_spec,
    parse_read_printer_status_spec,
    parse_read_process_list_spec,
    parse_read_progress_bar_spec,
    parse_read_screen_orientation_spec,
    parse_read_scroll_position_spec,
    parse_read_security_and_defender_posture_spec,
    parse_read_sleep_and_display_timeouts_spec,
    parse_read_status_bar_spec,
    parse_read_system_locale_spec,
    parse_read_system_metrics_spec,
    parse_read_text_selection_spec,
    parse_read_tooltip_spec,
    parse_read_tray_icons_spec,
    parse_read_virtual_desktop_spec,
    parse_read_window_state_spec,
    parse_read_window_zorder_spec,
    parse_read_windows_services_spec,
    parse_read_windows_session_info_spec,
    parse_read_wireless_and_bluetooth_radios_spec,
    parse_read_font_and_cleartype_settings_spec,
    parse_read_taskbar_and_shell_settings_spec,
    parse_read_cpu_and_memory_load_spec,
    parse_read_startup_and_boot_performance_spec,
    parse_read_usb_and_storage_topology_spec,
    parse_read_display_dpi_and_scaling_profile_spec,
    parse_read_scheduled_maintenance_and_update_state_spec,
    parse_read_virtualization_and_sandbox_posture_spec,
    parse_read_display_color_and_icm_profile_spec,
    parse_read_windows_time_sync_and_clock_health_spec,
    parse_read_windows_clipboard_and_shell_history_policy_spec,
    parse_read_windows_filesystem_and_codepage_posture_spec,
    parse_read_windows_graphics_capture_and_dwm_composition_spec,
    parse_read_windows_tls_and_proxy_posture_spec,
    parse_read_windows_device_encryption_and_tpm_posture_spec,
    parse_read_windows_event_log_and_reliability_posture_spec,
    parse_read_windows_speech_and_dictation_posture_spec,
    parse_read_windows_network_firewall_and_dns_posture_spec,
    parse_read_windows_certificate_store_and_trust_posture_spec,
    parse_read_windows_remote_access_and_smb_posture_spec,
    parse_read_windows_smartscreen_and_exploit_protection_posture_spec,
    parse_read_windows_sign_in_and_lock_policy_posture_spec,
    parse_read_windows_automation_readiness_digest_spec,
    parse_read_windows_shell_and_snap_multitasking_posture_spec,
)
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
    parse_read_monitors_spec,
    parse_read_window_list_spec,
    parse_window_arrange_spec,
    resolve_launch_target,
)

_PLACEHOLDER_RX = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_-]*)\s*\}\}")
_STATIC_GATEKEEPER = PreActionGatekeeper(SafetyConfig(strict_mode=False))
_DUMMY_CLICK = ClickAction(x=500, y=500)
_DUMMY_FG = ForegroundWindowInfo(hwnd=0, pid=0, process_name="app.exe", window_title="App")


@lru_cache(maxsize=512)
def _static_eval_target(target_text: str) -> Any:
    return _STATIC_GATEKEEPER.evaluate(
        action=_DUMMY_CLICK,
        foreground=_DUMMY_FG,
        target_text=target_text,
    )


@lru_cache(maxsize=256)
def _static_eval_launch_proc(gk_proc: str) -> Any:
    return _STATIC_GATEKEEPER.evaluate(
        action=_DUMMY_CLICK,
        foreground=ForegroundWindowInfo(hwnd=0, pid=0, process_name=gk_proc, window_title=gk_proc),
    )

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
    "read_focused_control": parse_read_focused_control_spec,
    "read_text_selection": parse_read_text_selection_spec,
    "read_control_tree": parse_read_control_tree_spec,
    "read_active_dialog": parse_read_active_dialog_spec,
    "read_caret_position": parse_read_caret_position_spec,
    "read_status_bar": parse_read_status_bar_spec,
    "read_pixel_color": parse_read_pixel_color_spec,
    "read_progress_bar": parse_read_progress_bar_spec,
    "read_tooltip": parse_read_tooltip_spec,
    "read_scroll_position": parse_read_scroll_position_spec,
    "read_cursor_state": parse_read_cursor_state_spec,
    "read_keyboard_state": parse_read_keyboard_state_spec,
    "read_system_metrics": parse_read_system_metrics_spec,
    "read_active_menu": parse_read_active_menu_spec,
    "read_window_state": parse_read_window_state_spec,
    "read_clipboard_meta": parse_read_clipboard_meta_spec,
    "read_audio_state": parse_read_audio_state_spec,
    "read_tray_icons": parse_read_tray_icons_spec,
    "read_network_state": parse_read_network_state_spec,
    "read_process_list": parse_read_process_list_spec,
    "read_disk_space": parse_read_disk_space_spec,
    "read_display_theme": parse_read_display_theme_spec,
    "read_system_locale": parse_read_system_locale_spec,
    "read_input_devices": parse_read_input_devices_spec,
    "read_screen_orientation": parse_read_screen_orientation_spec,
    "read_window_zorder": parse_read_window_zorder_spec,
    "read_power_profile": parse_read_power_profile_spec,
    "read_virtual_desktop": parse_read_virtual_desktop_spec,
    "read_notification_dnd": parse_read_notification_dnd_spec,
    "read_printer_status": parse_read_printer_status_spec,
    "read_accessibility_settings": parse_read_accessibility_settings_spec,
    "read_display_hdr_and_nightlight": parse_read_display_hdr_and_nightlight_spec,
    "read_windows_services": parse_read_windows_services_spec,
    "read_os_and_hardware_profile": parse_read_os_and_hardware_profile_spec,
    "read_default_apps": parse_read_default_apps_spec,
    "read_media_and_camera_privacy": parse_read_media_and_camera_privacy_spec,
    "read_sleep_and_display_timeouts": parse_read_sleep_and_display_timeouts_spec,
    "read_gpu_and_graphics_adapters": parse_read_gpu_and_graphics_adapters_spec,
    "read_security_and_defender_posture": parse_read_security_and_defender_posture_spec,
    "read_windows_session_info": parse_read_windows_session_info_spec,
    "read_wireless_and_bluetooth_radios": parse_read_wireless_and_bluetooth_radios_spec,
    "read_font_and_cleartype_settings": parse_read_font_and_cleartype_settings_spec,
    "read_taskbar_and_shell_settings": parse_read_taskbar_and_shell_settings_spec,
    "read_cpu_and_memory_load": parse_read_cpu_and_memory_load_spec,
    "read_startup_and_boot_performance": parse_read_startup_and_boot_performance_spec,
    "read_usb_and_storage_topology": parse_read_usb_and_storage_topology_spec,
    "read_display_dpi_and_scaling_profile": parse_read_display_dpi_and_scaling_profile_spec,
    "read_scheduled_maintenance_and_update_state": parse_read_scheduled_maintenance_and_update_state_spec,
    "read_virtualization_and_sandbox_posture": parse_read_virtualization_and_sandbox_posture_spec,
    "read_display_color_and_icm_profile": parse_read_display_color_and_icm_profile_spec,
    "read_windows_time_sync_and_clock_health": parse_read_windows_time_sync_and_clock_health_spec,
    "read_windows_clipboard_and_shell_history_policy": parse_read_windows_clipboard_and_shell_history_policy_spec,
    "read_windows_filesystem_and_codepage_posture": parse_read_windows_filesystem_and_codepage_posture_spec,
    "read_windows_graphics_capture_and_dwm_composition": parse_read_windows_graphics_capture_and_dwm_composition_spec,
    "read_windows_tls_and_proxy_posture": parse_read_windows_tls_and_proxy_posture_spec,
    "read_windows_device_encryption_and_tpm_posture": parse_read_windows_device_encryption_and_tpm_posture_spec,
    "read_windows_event_log_and_reliability_posture": parse_read_windows_event_log_and_reliability_posture_spec,
    "read_windows_speech_and_dictation_posture": parse_read_windows_speech_and_dictation_posture_spec,
    "read_windows_network_firewall_and_dns_posture": parse_read_windows_network_firewall_and_dns_posture_spec,
    "read_windows_certificate_store_and_trust_posture": parse_read_windows_certificate_store_and_trust_posture_spec,
    "read_windows_remote_access_and_smb_posture": parse_read_windows_remote_access_and_smb_posture_spec,
    "read_windows_smartscreen_and_exploit_protection_posture": parse_read_windows_smartscreen_and_exploit_protection_posture_spec,
    "read_windows_sign_in_and_lock_policy_posture": parse_read_windows_sign_in_and_lock_policy_posture_spec,
    "read_windows_automation_readiness_digest": parse_read_windows_automation_readiness_digest_spec,
    "read_windows_shell_and_snap_multitasking_posture": parse_read_windows_shell_and_snap_multitasking_posture_spec,
    "fill_form": parse_fill_form_spec,
    "read_window_list": parse_read_window_list_spec,
    "read_monitors": parse_read_monitors_spec,
    "invoke_control": parse_invoke_control_spec,
    "focus_control": parse_focus_control_spec,
    "set_value": parse_set_value_spec,
    "scroll_control": parse_scroll_control_spec,
    "select_list_item": parse_select_list_item_spec,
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

_RISK_AUDIT_KINDS: frozenset[str] = frozenset(
    {
        "launch_app",
        "file_dialog",
        "context_menu",
        "invoke_menu_bar",
        "fill_form",
        "invoke_control",
        "focus_control",
        "set_value",
        "hotkey",
    }
)


def _find_secret_paths(obj: Any, parts: tuple[Any, ...] = ()) -> list[str]:
    """Slow-path exact dotted path finder, ONLY called when the fast pre-scan detects a real secret."""
    hits: list[str] = []
    t = type(obj)
    if t is str:
        if len(obj) >= 20 and contains_sensitive_secret(obj):
            hits.append(_format_field_path(parts))
    elif t is dict or isinstance(obj, dict):
        for k, v in obj.items():
            hits.extend(_find_secret_paths(v, parts + (str(k),)))
    elif t is list or isinstance(obj, list):
        for i, item in enumerate(obj):
            hits.extend(_find_secret_paths(item, parts + (i,)))
    return hits


def _format_field_path(parts: tuple[Any, ...]) -> str:
    out = ""
    for p in parts:
        if type(p) is int:
            out += f"[{p}]"
        else:
            out = f"{out}.{p}" if out else str(p)
    return out


def _scan_and_substitute_single_pass(
    raw_actions: Any,
    merged_vars: dict[str, str],
) -> tuple[Any, list[str], bool]:
    """Fused single-pass secret pre-scan + copy-on-write `{{var}}` substitution over `actions`.

    Returns `(resolved_actions, unresolved_var_names, secret_hit_detected)`.
    Allocates ZERO path tuples and ZERO copies on clean actions without `{{` placeholders!
    """
    unresolved: list[str] = []
    unresolved_set: set[str] = set()
    secret_hit = False
    _rx_sub = _PLACEHOLDER_RX.sub
    _has_secret = contains_sensitive_secret

    def _rep(m: re.Match[str]) -> str:
        name = m.group(1)
        val = merged_vars.get(name)
        if val is not None:
            return val
        if name not in unresolved_set:
            unresolved_set.add(name)
            unresolved.append(name)
        return m.group(0)

    def _walk(v: Any) -> Any:
        nonlocal secret_hit
        t = type(v)
        if t is str:
            if len(v) >= 20 and _has_secret(v):
                secret_hit = True
            return _rx_sub(_rep, v) if "{{" in v else v
        if t is dict or isinstance(v, dict):
            out_d: dict[Any, Any] | None = None
            for k, val in v.items():
                vt = type(val)
                if vt is str:
                    if len(val) >= 20 and _has_secret(val):
                        secret_hit = True
                    nv: Any = _rx_sub(_rep, val) if "{{" in val else val
                elif vt is int or vt is bool or vt is float or val is None:
                    nv = val
                elif vt is list or vt is dict or isinstance(val, (list, dict)):
                    nv = _walk(val)
                else:
                    nv = val
                if out_d is not None:
                    out_d[k] = nv
                elif nv is not val:
                    out_d = dict(v)
                    out_d[k] = nv
            return v if out_d is None else out_d
        if t is list or isinstance(v, list):
            out_l: list[Any] | None = None
            for i, item in enumerate(v):
                it = type(item)
                if it is str:
                    if len(item) >= 20 and _has_secret(item):
                        secret_hit = True
                    ni: Any = _rx_sub(_rep, item) if "{{" in item else item
                elif it is int or it is bool or it is float or item is None:
                    ni = item
                elif it is dict or it is list or isinstance(item, (dict, list)):
                    ni = _walk(item)
                else:
                    ni = item
                if out_l is not None:
                    out_l[i] = ni
                elif ni is not item:
                    out_l = list(v)
                    out_l[i] = ni
            return v if out_l is None else out_l
        return v

    # Specialized flat-action-list fast path eliminates 1 recursive `_walk` call per action dict!
    if type(raw_actions) is list:
        out_actions: list[Any] | None = None
        for i, act in enumerate(raw_actions):
            if type(act) is dict:
                out_d: dict[Any, Any] | None = None
                for k, val in act.items():
                    vt = type(val)
                    if vt is str:
                        if len(val) >= 20 and _has_secret(val):
                            secret_hit = True
                        nv: Any = _rx_sub(_rep, val) if "{{" in val else val
                    elif vt is int or vt is bool or vt is float or val is None:
                        continue
                    elif vt is list:
                        # Fast inline path for flat list[str] fields (`keys`, `menu_path`, `args`, etc.)
                        out_l: list[Any] | None = None
                        for j, item in enumerate(val):
                            it = type(item)
                            if it is str:
                                if len(item) >= 20 and _has_secret(item):
                                    secret_hit = True
                                ni: Any = _rx_sub(_rep, item) if "{{" in item else item
                            elif it is int or it is bool or it is float or item is None:
                                continue
                            elif it is dict or it is list or isinstance(item, (dict, list)):
                                ni = _walk(item)
                            else:
                                continue
                            if out_l is not None:
                                out_l[j] = ni
                            elif ni is not item:
                                out_l = list(val)
                                out_l[j] = ni
                        nv = val if out_l is None else out_l
                    elif vt is dict or isinstance(val, (list, dict)):
                        nv = _walk(val)
                    else:
                        continue
                    if out_d is not None:
                        out_d[k] = nv
                    elif nv is not val:
                        out_d = dict(act)
                        out_d[k] = nv
                na: Any = act if out_d is None else out_d
            else:
                na = _walk(act)
            if out_actions is not None:
                out_actions[i] = na
            elif na is not act:
                out_actions = list(raw_actions)
                out_actions[i] = na
        return (raw_actions if out_actions is None else out_actions, unresolved, secret_hit)

    return (_walk(raw_actions), unresolved, secret_hit)


def _substitute_vars_lenient(obj: Any, merged_vars: dict[str, str]) -> tuple[Any, list[str]]:
    resolved, unresolved, _ = _scan_and_substitute_single_pass(obj, merged_vars)
    return (resolved, unresolved)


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

    resolved_actions, unresolved_vars, actions_secret_hit = _scan_and_substitute_single_pass(
        raw_actions, merged_vars
    )
    if unresolved_vars:
        errors.append(
            {
                "step": 0,
                "code": "unresolved_vars",
                "vars": unresolved_vars,
                "message": f"Unresolved template variable(s): {', '.join(unresolved_vars)} (pass --var KEY=VALUE or add under 'vars')",
            }
        )

    # Check non-action top-level fields (`name`, `vars`, extra keys) for secrets + resolve exact paths only on hit!
    meta_secret_hit = False
    if isinstance(raw_payload, dict):
        _hs = contains_sensitive_secret
        for k, v in raw_payload.items():
            if k == "actions":
                continue
            vt = type(v)
            if vt is str:
                if len(v) >= 20 and _hs(v):
                    meta_secret_hit = True
            elif vt is dict:
                for mv in v.values():
                    if type(mv) is str and len(mv) >= 20 and _hs(mv):
                        meta_secret_hit = True
            elif vt is list:
                if _find_secret_paths(v):
                    meta_secret_hit = True
    if actions_secret_hit or meta_secret_hit:
        for fpath in _find_secret_paths(raw_payload):
            errors.append(
                {
                    "step": 0,
                    "code": "hardcoded_secret",
                    "field": fpath,
                    "message": f"Hardcoded credential/API-key detected at '{fpath}' — parameterize via {{{{secret}}}} instead!",
                }
            )

    _eval_target = _static_eval_target
    _eval_launch = _static_eval_launch_proc
    _parsers = _SEMANTIC_PARSERS
    _validate_low_level = ACTION_VALIDATOR
    _risk_kinds = _RISK_AUDIT_KINDS
    semantic_count = 0
    low_level_count = 0
    kind_counts: dict[str, int] = {}

    for idx, act in enumerate(resolved_actions if isinstance(resolved_actions, list) else []):
        step_no = idx + 1
        if type(act) is not dict and not isinstance(act, dict):
            errors.append({"step": step_no, "code": "invalid_action", "message": f"actions[{idx}] must be an object"})
            continue
        raw_kind = act.get("kind")
        kind = raw_kind if (type(raw_kind) is str and raw_kind) else str(raw_kind or "")
        if not kind:
            errors.append({"step": step_no, "code": "missing_kind", "message": f"actions[{idx}] is missing 'kind'"})
            continue

        kind_counts[kind] = kind_counts.get(kind, 0) + 1
        parser_fn = _parsers.get(kind)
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
                parsed = _validate_low_level(act)
            except Exception as exc:
                errors.append({"step": step_no, "kind": kind, "code": "schema_error", "message": str(exc)})
                continue

        # Static safety & Tier-2/3 risk audit (O(1) set guard skips all 8 branches for 82+ non-risk kinds)!
        if kind not in _risk_kinds:
            continue
        if kind == "launch_app":
            _exe, _mp, gk_proc = resolve_launch_target(parsed.app)
            dec = _eval_launch(gk_proc)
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
            why = is_sensitive_file_path(parsed.path)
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
            dec = _eval_target(leaf)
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
                dec = _eval_target(parsed.submit_button)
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
                dec = _eval_target(lbl)
                if dec.verdict == GateVerdict.REQUIRE_CONFIRMATION:
                    warnings.append(
                        {
                            "step": step_no,
                            "kind": kind,
                            "code": "tier2_dangerous_invoke",
                            "message": f"Step {step_no} invoke_control target {lbl!r} requires local confirmation: {dec.reason}",
                        }
                    )
        elif kind in ("focus_control", "set_value"):
            if parsed.control_type.lower() == "passwordbox":
                errors.append(
                    {
                        "step": step_no,
                        "kind": kind,
                        "code": "tier3_password_control",
                        "message": f"Step {step_no} {kind} targets Tier-3 forbidden PasswordBox control",
                    }
                )
        elif kind == "hotkey":
            has_shift = False
            has_del = False
            for _k in parsed.keys:
                _kl = _k if _k.islower() else _k.lower()
                if _kl == "shift":
                    has_shift = True
                elif _kl == "delete" or _kl == "del":
                    has_del = True
            if has_shift and has_del:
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
