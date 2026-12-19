"""Self-contained offline HTML execution trace report exporter (`veripane run --trace-out <file.html>`).

Generates a single zero-CDN, XSS-escaped, privacy-safe Playwright-style waterfall report
showing every playbook step's action kind, pass/fail/denied/skipped status, timing bar,
safety tier, and expandable JSON grounding/assertion/verification evidence.
"""

from __future__ import annotations

import datetime as _dt
import html
import json
from json import encoder as _json_encoder
from pathlib import Path
from typing import Any


_STEP_DURATION_KEYS = (
    "launch_result",
    "close_result",
    "focus_result",
    "assert_result",
    "wait_result",
    "scroll_result",
    "read_result",
    "toggle_result",
    "select_result",
    "arrange_result",
    "clipboard_result",
    "file_dialog_result",
    "table_result",
    "context_menu_result",
    "slider_result",
    "tab_result",
    "tree_result",
    "menu_bar_result",
    "control_state_result",
    "focused_control_result",
    "text_selection_result",
    "control_tree_result",
    "active_dialog_result",
    "caret_position_result",
    "status_bar_result",
    "pixel_color_result",
    "progress_bar_result",
    "tooltip_result",
    "scroll_position_result",
    "cursor_state_result",
    "keyboard_state_result",
    "system_metrics_result",
    "active_menu_result",
    "window_state_result",
    "clipboard_meta_result",
    "audio_state_result",
    "tray_icons_result",
    "network_state_result",
    "process_list_result",
    "disk_space_result",
    "display_theme_result",
    "system_locale_result",
    "input_devices_result",
    "screen_orientation_result",
    "window_zorder_result",
    "power_profile_result",
    "virtual_desktop_result",
    "notification_dnd_result",
    "printer_status_result",
    "accessibility_settings_result",
    "display_hdr_nightlight_result",
    "windows_services_result",
    "os_hardware_profile_result",
    "default_apps_result",
    "media_camera_privacy_result",
    "sleep_display_timeouts_result",
    "gpu_adapters_result",
    "security_posture_result",
    "windows_session_info_result",
    "wireless_radios_result",
    "font_cleartype_result",
    "taskbar_shell_result",
    "cpu_memory_load_result",
    "startup_boot_result",
    "storage_topology_result",
    "dpi_scaling_result",
    "maintenance_update_result",
    "virtualization_posture_result",
    "display_color_icm_result",
    "time_sync_clock_result",
    "clipboard_shell_policy_result",
    "filesystem_codepage_result",
    "dwm_composition_result",
    "tls_proxy_posture_result",
    "tpm_encryption_posture_result",
    "event_log_reliability_result",
    "speech_dictation_posture_result",
    "dns_firewall_posture_result",
    "certificate_trust_posture_result",
    "remote_access_smb_posture_result",
    "smartscreen_exploit_posture_result",
    "sign_in_lock_policy_result",
    "automation_readiness_digest_result",
    "shell_snap_multitasking_result",
    "form_result",
    "window_list_result",
    "monitors_result",
    "invoke_result",
    "focus_control_result",
    "set_value_result",
    "scroll_control_result",
    "select_list_item_result",
)

_STEP_DURATION_KEY_SET: frozenset[str] = frozenset(_STEP_DURATION_KEYS)

# Pre-built C `_json.make_encoder` skips per-call `JSONEncoder.iterencode` setup overhead;
# collapsed `<details><pre class="json-pre">` blocks pretty-print lazily in browser JS on click.
_FALLBACK_JSON_ENCODE = json.JSONEncoder(ensure_ascii=False, separators=(", ", ": ")).encode
_C_MAKE_ENCODER = getattr(_json_encoder, "c_make_encoder", None)
if _C_MAKE_ENCODER is not None:
    _C_ENCODER_CALL = _C_MAKE_ENCODER(
        None, None, _json_encoder.encode_basestring, None, ": ", ", ", False, False, True
    )
    _JOIN_EMPTY = "".join

    def _FAST_JSON_ENCODE(obj: Any) -> str:
        return _JOIN_EMPTY(_C_ENCODER_CALL(obj, 0))

    def _encode_sanitized_json(obj: Any) -> str:
        """Encode-first mathematical fast path: 100% bit-exact equivalent to `_FAST_JSON_ENCODE(_sanitize_for_trace(obj))`."""
        try:
            raw = _JOIN_EMPTY(_C_ENCODER_CALL(obj, 0))
        except Exception:
            return _FALLBACK_JSON_ENCODE(_sanitize_for_trace(obj))
        if len(raw) <= 2000 and "image_base64" not in raw and "raw_title" not in raw:
            return raw
        return _JOIN_EMPTY(_C_ENCODER_CALL(_sanitize_for_trace(obj), 0))
else:
    _FAST_JSON_ENCODE = _FALLBACK_JSON_ENCODE

    def _encode_sanitized_json(obj: Any) -> str:
        try:
            raw = _FALLBACK_JSON_ENCODE(obj)
        except Exception:
            return _FALLBACK_JSON_ENCODE(_sanitize_for_trace(obj))
        if len(raw) <= 2000 and "image_base64" not in raw and "raw_title" not in raw:
            return raw
        return _FALLBACK_JSON_ENCODE(_sanitize_for_trace(obj))


def _escape_html_text(text: str) -> str:
    """Fast XSS-safe escaping for HTML text nodes (`<pre>`, `<td>`, `<div>`; not quoted attributes)."""
    if "&" in text:
        text = text.replace("&", "&amp;")
    if "<" in text:
        text = text.replace("<", "&lt;")
    if ">" in text:
        text = text.replace(">", "&gt;")
    return text


def _extract_step_duration_ms(step: dict[str, Any]) -> float:
    key_set = _STEP_DURATION_KEY_SET
    for k, sub in step.items():
        if type(sub) is dict and k in key_set:
            ems = sub.get("elapsed_ms")
            if type(ems) is float or type(ems) is int:
                return float(ems) if ems > 0 else 0.0
    gt = step.get("resolved_target") or step.get("grounding")
    if type(gt) is dict:
        ems = gt.get("grounding_ms")
        if type(ems) is float or type(ems) is int:
            return float(ems) if ems > 0 else 0.0
        ems = gt.get("elapsed_ms")
        if type(ems) is float or type(ems) is int:
            return float(ems) if ems > 0 else 0.0
    return 0.0


def _step_badge(step: dict[str, Any]) -> tuple[str, str]:
    if step.get("blocked_by_emergency_stop"):
        return ("E-STOP", "badge-estop")
    if step.get("confirmation_required"):
        return ("CONFIRM", "badge-warn")
    if step.get("verdict") == "deny":
        return ("DENIED", "badge-fail")
    if step.get("ok"):
        return ("DRY-RUN" if step.get("dry_run") else "PASS", "badge-pass")
    return ("FAIL", "badge-fail")


def _sanitize_for_trace(obj: Any) -> Any:
    """Strips huge base64 blobs & raw titles using copy-on-write (zero alloc on clean dicts/lists)."""
    t = type(obj)
    if t is str:
        if len(obj) > 2000:
            return obj[:2000] + f"... [truncated {len(obj) - 2000} chars]"
        return obj
    if t is int or t is float or t is bool or obj is None:
        return obj
    if t is dict or isinstance(obj, dict):
        if "image_base64" not in obj and "raw_title" not in obj:
            out: dict[str, Any] | None = None
            for k, v in obj.items():
                vt = type(v)
                if vt is int or vt is float or vt is bool or v is None:
                    if out is not None:
                        out[k] = v
                    continue
                if vt is str:
                    nv: Any = (v[:2000] + f"... [truncated {len(v) - 2000} chars]") if len(v) > 2000 else v
                else:
                    nv = _sanitize_for_trace(v)
                if out is not None:
                    out[k] = nv
                elif nv is not v:
                    out = dict(obj)
                    out[k] = nv
            return obj if out is None else out
        return {
            k: _sanitize_for_trace(v)
            for k, v in obj.items()
            if k != "image_base64" and k != "raw_title"
        }
    if t is list or isinstance(obj, list):
        out_l: list[Any] | None = None
        for i, x in enumerate(obj):
            xt = type(x)
            if xt is int or xt is float or xt is bool or x is None:
                if out_l is not None:
                    out_l[i] = x
                continue
            if xt is str:
                nx: Any = (x[:2000] + f"... [truncated {len(x) - 2000} chars]") if len(x) > 2000 else x
            else:
                nx = _sanitize_for_trace(x)
            if out_l is not None:
                out_l[i] = nx
            elif nx is not x:
                out_l = list(obj)
                out_l[i] = nx
        return obj if out_l is None else out_l
    return obj


def render_trace_html(
    playbook_name: str,
    result: dict[str, Any],
    *,
    live: bool = False,
) -> str:
    """Renders a self-contained offline HTML waterfall report for a `veripane run` batch result."""
    ok = bool(result.get("ok"))
    status = str(result.get("status") or ("completed" if ok else "failed"))
    mode = "LIVE" if live else "DRY-RUN"
    total_ms = float(result.get("duration_ms") or 0.0)
    version = str(result.get("version") or "unknown")
    req_cnt = int(result.get("requested_count") or 0)
    exe_cnt = int(result.get("executed_count") or 0)
    blk_cnt = int(result.get("blocked_count") or 0)
    skp_cnt = int(result.get("skipped_count") or 0)
    reason = str(result.get("reason") or "")
    ts_str = _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    steps: list[dict[str, Any]] = list(result.get("results") or [])
    step_durs = [_extract_step_duration_ms(s) for s in steps]
    bar_scale = max(total_ms, sum(step_durs), 1.0)
    inv_scale = 100.0 / bar_scale

    _enc_san = _encode_sanitized_json
    _esc = _escape_html_text
    rows_html: list[str] = []
    _append = rows_html.append
    for idx, step in enumerate(steps):
        step_no = int(step.get("step") or (idx + 1))
        act = step.get("action")
        kind = str(act.get("kind") or "unknown") if type(act) is dict else "unknown"
        badge_txt, badge_cls = _step_badge(step)
        tier = str(step.get("tier") or "")
        msg = str(step.get("message") or "")
        dur = step_durs[idx]
        pct = dur * inv_scale
        if pct > 100.0:
            pct = 100.0
        elif dur > 0.0 and pct < 2.0:
            pct = 2.0
        elif dur <= 0.0:
            pct = 0.0
        detail_json = _enc_san(step)
        if "&" in detail_json or "<" in detail_json or ">" in detail_json:
            detail_json = _esc(detail_json)
        if "&" in kind or "<" in kind or ">" in kind:
            kind = _esc(kind)
        if "&" in tier or "<" in tier or ">" in tier:
            tier = _esc(tier)
        if "&" in msg or "<" in msg or ">" in msg:
            msg = _esc(msg)
        _append(
            f'<tr>\n'
            f'  <td class="mono">#{step_no}</td>\n'
            f'  <td><span class="kind-pill">{kind}</span></td>\n'
            f'  <td><span class="badge {badge_cls}">{badge_txt}</span></td>\n'
            f'  <td class="mono">{tier}</td>\n'
            f'  <td class="dur-cell">\n'
            f'    <div class="dur-val mono">{dur:.1f} ms</div>\n'
            f'    <div class="bar-track"><div class="bar-fill {badge_cls}" style="width:{pct:.1f}%"></div></div>\n'
            f'  </td>\n'
            f'  <td>\n'
            f'    <div class="msg">{msg}</div>\n'
            f'    <details><summary>Inspect JSON evidence</summary><pre class="json-pre">{detail_json}</pre></details>\n'
            f'  </td>\n'
            f'</tr>'
        )

    if not rows_html:
        rows_html.append('<tr><td colspan="6" class="empty">No step records produced (failed during pre-validation).</td></tr>')

    overall_cls = "badge-pass" if ok else "badge-fail"
    reason_banner = (
        f'<div class="reason-box"><strong>Failure / Stop Reason:</strong> {html.escape(reason)}</div>'
        if reason and not ok
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VeriPane Trace — {html.escape(playbook_name)}</title>
<style>
  :root {{
    --bg: #0b1120; --card: #111827; --border: #1f2937; --fg: #e5e7eb; --muted: #9ca3af;
    --pass: #10b981; --fail: #ef4444; --warn: #f59e0b; --accent: #38bdf8;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; padding: 24px; background: var(--bg); color: var(--fg); font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }}
  .wrap {{ max-width: 1180px; margin: 0 auto; }}
  header {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 18px; }}
  h1 {{ margin: 0; font-size: 20px; font-weight: 700; color: #f8fafc; }}
  .meta {{ color: var(--muted); font-size: 12px; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 18px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }}
  .card .k {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .04em; }}
  .card .v {{ font-size: 18px; font-weight: 700; margin-top: 2px; }}
  .reason-box {{ background: rgba(239,68,68,.12); border: 1px solid rgba(239,68,68,.4); color: #fecaca; padding: 10px 14px; border-radius: 8px; margin-bottom: 16px; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ background: #0f172a; color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .04em; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }}
  .kind-pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; background: rgba(56,189,248,.14); color: var(--accent); font-family: ui-monospace, Consolas, monospace; font-size: 12px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 700; }}
  .badge-pass {{ background: rgba(16,185,129,.18); color: #6ee7b7; }}
  .badge-fail {{ background: rgba(239,68,68,.18); color: #fca5a5; }}
  .badge-warn {{ background: rgba(245,158,11,.2); color: #fcd34d; }}
  .badge-estop {{ background: rgba(239,68,68,.35); color: #fff; }}
  .dur-cell {{ min-width: 120px; }}
  .bar-track {{ height: 6px; background: #1e293b; border-radius: 4px; overflow: hidden; margin-top: 4px; }}
  .bar-fill {{ height: 100%; border-radius: 4px; }}
  .bar-fill.badge-pass {{ background: var(--pass); }}
  .bar-fill.badge-fail, .bar-fill.badge-estop {{ background: var(--fail); }}
  .bar-fill.badge-warn {{ background: var(--warn); }}
  .msg {{ color: #e2e8f0; margin-bottom: 4px; word-break: break-word; }}
  details summary {{ cursor: pointer; color: var(--muted); font-size: 12px; }}
  .json-pre {{ margin: 6px 0 0; padding: 10px; background: #090d16; border: 1px solid var(--border); border-radius: 6px; overflow-x: auto; font-size: 11px; color: #cbd5e1; max-height: 280px; }}
  .empty {{ text-align: center; color: var(--muted); padding: 24px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>VeriPane Execution Trace — {html.escape(playbook_name)}</h1>
      <div class="meta">Version {html.escape(version)} · Mode: {mode} · Generated {html.escape(ts_str)}</div>
    </div>
    <div><span class="badge {overall_cls}">{html.escape(status.upper())}</span></div>
  </header>
  <div class="cards">
    <div class="card"><div class="k">Total Duration</div><div class="v mono">{total_ms:.1f} ms</div></div>
    <div class="card"><div class="k">Executed Steps</div><div class="v mono">{exe_cnt} / {req_cnt}</div></div>
    <div class="card"><div class="k">Blocked</div><div class="v mono">{blk_cnt}</div></div>
    <div class="card"><div class="k">Skipped</div><div class="v mono">{skp_cnt}</div></div>
    <div class="card"><div class="k">Execution Mode</div><div class="v mono">{mode}</div></div>
  </div>
  {reason_banner}
  <table>
    <thead>
      <tr><th>Step</th><th>Action</th><th>Status</th><th>Safety Tier</th><th>Timing</th><th>Message &amp; Evidence</th></tr>
    </thead>
    <tbody>
      {"".join(rows_html)}
    </tbody>
  </table>
</div>
<script>
document.addEventListener('toggle', function(ev) {{
  var d = ev.target;
  if (!d || d.tagName !== 'DETAILS' || !d.open) return;
  var pre = d.querySelector('pre.json-pre');
  if (!pre || pre.dataset.pp) return;
  try {{ pre.textContent = JSON.stringify(JSON.parse(pre.textContent), null, 2); }} catch (_) {{}}
  pre.dataset.pp = '1';
}}, true);
</script>
</body>
</html>
"""


def write_trace_report(
    out_path: str | Path,
    playbook_name: str,
    result: dict[str, Any],
    *,
    live: bool = False,
) -> Path:
    """Writes a self-contained HTML trace report to `out_path` (creating parent directories)."""
    target = Path(out_path).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_trace_html(playbook_name, result, live=live), encoding="utf-8")
    return target
