"""Structured JSONL audit log replay timeline & safe Dry-Run playbook exporter (`veripane audit-replay`).

Reads VeriPane's append-only `mcp_audit.jsonl`, strips any sensitive/oversized fields, computes
operational & safety summaries (One-Time Auth grants, danger confirmations, E-Stops, undos, blocks),
renders a zero-CDN interactive offline HTML playback timeline, and optionally exports safe executed
actions back into a reproducible declarative JSON playbook ready for `veripane run <file.json>`.
"""

from __future__ import annotations

import datetime as _dt
import html
import json
from pathlib import Path
from typing import Any

from veripane_brain.audit import iter_lines_reverse
from veripane_brain.trace_report import (
    _FAST_JSON_ENCODE,
    _encode_sanitized_json,
    _escape_html_text,
    _sanitize_for_trace,
)


def load_audit_entries(
    audit_path: str | Path,
    *,
    limit: int = 200,
    session_id: str = "",
    tool_filter: str = "",
) -> list[dict[str, Any]]:
    """Loads & filters JSONL audit entries via O(1) reverse-chunk tail seek (chronological order)."""
    p = Path(audit_path)
    if not p.is_file():
        raise FileNotFoundError(f"Audit log file not found: {p}")

    lim = max(1, min(5000, int(limit)))
    sid_want = session_id.strip()
    tool_want = tool_filter.strip().lower()
    # Exact ASCII byte prefilters avoid decoding & parsing non-matching lines!
    sid_bytes = sid_want.encode("utf-8") if (sid_want and sid_want.isascii()) else b""
    tool_bytes = tool_want.encode("ascii") if (tool_want and tool_want.isascii()) else b""

    rev_rows: list[dict[str, Any]] = []
    for raw_b in iter_lines_reverse(p):
        if sid_bytes and sid_bytes not in raw_b:
            continue
        if tool_bytes and tool_bytes not in raw_b.lower():
            continue
        try:
            obj = json.loads(raw_b.decode("utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        if sid_want and str(obj.get("session_id") or "") != sid_want:
            continue
        if tool_want and str(obj.get("tool") or "").strip().lower() != tool_want:
            continue
        rev_rows.append(obj)
        if len(rev_rows) >= lim:
            break

    rev_rows.reverse()
    return rev_rows


def summarize_audit_entries(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Computes safety, authorization, and latency metrics across audit log entries."""
    total = len(entries)
    ok_count = 0
    blocked_count = 0
    estop_count = 0
    one_time_count = 0
    danger_confirm_count = 0
    undo_count = 0
    total_ms = 0.0
    tool_counts: dict[str, int] = {}

    for e in entries:
        ok = bool(e.get("ok"))
        ev_type = str(e.get("event_type") or "")
        tool = str(e.get("tool") or "unknown")
        verdict = str(e.get("verdict") or "")
        tool_counts[tool] = tool_counts.get(tool, 0) + 1
        total_ms += float(e.get("duration_ms") or 0.0)
        if ok:
            ok_count += 1
        if (not ok) or ("denied" in verdict) or ("blocked" in verdict) or ("confirmation" in verdict):
            blocked_count += 1
        if "stop" in verdict or tool == "safety_emergency_stop":
            estop_count += 1
        if ev_type == "one_time_auth":
            one_time_count += 1
        if ev_type == "danger_confirm":
            danger_confirm_count += 1
        if ev_type == "undo":
            undo_count += 1

    return {
        "total_events": total,
        "ok_count": ok_count,
        "blocked_or_failed_count": blocked_count,
        "estop_count": estop_count,
        "one_time_auth_events": one_time_count,
        "danger_confirmation_events": danger_confirm_count,
        "undo_events": undo_count,
        "total_duration_ms": round(total_ms, 1),
        "tool_counts": dict(sorted(tool_counts.items())),
    }


def export_replay_playbook(
    entries: list[dict[str, Any]],
    *,
    name: str = "VeriPane Audit Replay Playbook",
) -> dict[str, Any]:
    """Extracts ONLY safe, successfully executed `desktop_perform_actions` steps into a Dry-Run playbook.

    Strictly skips any denied, Tier-3, confirmation-required, or E-Stop-blocked steps so replaying
    an audit log NEVER replays blocked or dangerous actions.
    """
    actions: list[dict[str, Any]] = []
    skipped_unsafe = 0
    for e in entries:
        if str(e.get("tool") or "") != "desktop_perform_actions":
            continue
        details = e.get("details")
        if not isinstance(details, dict):
            continue
        steps = details.get("results")
        if not isinstance(steps, list):
            continue
        for step in steps:
            if not isinstance(step, dict):
                continue
            tier = str(step.get("tier") or "")
            if (
                not step.get("ok")
                or not step.get("executed")
                or step.get("blocked_by_emergency_stop")
                or step.get("confirmation_required")
                or tier in ("tier2_confirm_each", "tier3_never_touch")
            ):
                skipped_unsafe += 1
                continue
            act = step.get("action")
            if isinstance(act, dict) and act.get("kind"):
                actions.append(dict(act))

    return {
        "name": name,
        "exported_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "source_events_scanned": len(entries),
        "exported_action_count": len(actions),
        "skipped_blocked_or_unsafe_steps": skipped_unsafe,
        "verify_after": False,
        "actions": actions,
    }


def _classify_event_group(entry: dict[str, Any]) -> tuple[str, str, str]:
    """Returns `(filter_group, badge_text, badge_class)` for an audit event."""
    ev_type = str(entry.get("event_type") or "")
    tool = str(entry.get("tool") or "")
    verdict = str(entry.get("verdict") or "")
    ok = bool(entry.get("ok"))

    if "stop" in verdict or tool == "safety_emergency_stop":
        return ("estop", "E-STOP", "badge-estop")
    if ev_type in ("one_time_auth", "session", "danger_confirm", "safety"):
        if not ok or "denied" in verdict:
            return ("blocked", "DENIED", "badge-fail")
        return ("auth", verdict.upper()[:14] or "AUTH", "badge-auth")
    if ev_type == "undo":
        return ("action", "UNDO", "badge-warn")
    if not ok:
        return ("blocked", "BLOCKED" if "denied" in verdict or "confirm" in verdict else "FAIL", "badge-fail")
    return ("action", "OK", "badge-pass")


def render_audit_replay_html(
    entries: list[dict[str, Any]],
    *,
    title: str = "VeriPane Audit Replay Timeline",
) -> str:
    """Renders a self-contained zero-CDN offline HTML audit timeline with client-side filters."""
    total = len(entries)
    ok_count = 0
    blocked_count = 0
    estop_count = 0
    one_time_count = 0
    danger_confirm_count = 0
    undo_count = 0
    max_ms = 1.0
    # Single-pass field extraction + classification avoids re-reading 5 dict keys per entry on pass 2!
    parsed_meta: list[tuple[str, str, str, str, str, str, str, float]] = []
    _meta_append = parsed_meta.append
    _auth_events = ("one_time_auth", "session", "danger_confirm", "safety")

    for e in entries:
        ok = bool(e.get("ok"))
        ev_type = e.get("event_type") or ""
        if type(ev_type) is not str:
            ev_type = str(ev_type)
        tool = e.get("tool") or "unknown"
        if type(tool) is not str:
            tool = str(tool)
        verdict = e.get("verdict") or ""
        if type(verdict) is not str:
            verdict = str(verdict)
        ts = e.get("timestamp") or ""
        if type(ts) is not str:
            ts = str(ts)
        tier = e.get("auth_tier") or ""
        if type(tier) is not str:
            tier = str(tier)
        dur_raw = e.get("duration_ms")
        dur = float(dur_raw) if dur_raw else 0.0
        if dur > max_ms:
            max_ms = dur
        if ok:
            ok_count += 1
        has_denied = "denied" in verdict
        if (not ok) or has_denied or ("blocked" in verdict) or ("confirmation" in verdict):
            blocked_count += 1
        is_stop = ("stop" in verdict) or (tool == "safety_emergency_stop")
        if is_stop:
            estop_count += 1
            grp, btxt, bcls = "estop", "E-STOP", "badge-estop"
        elif ev_type in _auth_events:
            if ev_type == "one_time_auth":
                one_time_count += 1
            elif ev_type == "danger_confirm":
                danger_confirm_count += 1
            if (not ok) or has_denied:
                grp, btxt, bcls = "blocked", "DENIED", "badge-fail"
            else:
                grp, btxt, bcls = "auth", (verdict.upper()[:14] or "AUTH"), "badge-auth"
        elif ev_type == "undo":
            undo_count += 1
            grp, btxt, bcls = "action", "UNDO", "badge-warn"
        elif not ok:
            grp = "blocked"
            btxt = "BLOCKED" if (has_denied or "confirm" in verdict) else "FAIL"
            bcls = "badge-fail"
        else:
            grp, btxt, bcls = "action", "OK", "badge-pass"
        _meta_append((grp, btxt, bcls, ts, tool, verdict, tier, dur))

    inv_max_ms = 100.0 / max_ms
    gen_ts = _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    _enc_san = _encode_sanitized_json
    _esc = _escape_html_text
    rows: list[str] = []
    _append = rows.append
    for idx, (entry, (grp, btxt, bcls, ts, tool, verdict, tier, dur)) in enumerate(zip(entries, parsed_meta), 1):
        pct = dur * inv_max_ms
        if pct > 100.0:
            pct = 100.0
        elif dur > 0.0 and pct < 2.0:
            pct = 2.0
        elif dur <= 0.0:
            pct = 0.0
        sanitized = _enc_san(entry)
        if "&" in sanitized or "<" in sanitized or ">" in sanitized:
            sanitized = _esc(sanitized)
        if "&" in ts or "<" in ts or ">" in ts:
            ts = _esc(ts)
        if "&" in tool or "<" in tool or ">" in tool:
            tool = _esc(tool)
        if "&" in btxt or "<" in btxt or ">" in btxt:
            btxt = _esc(btxt)
        if "&" in verdict or "<" in verdict or ">" in verdict:
            verdict = _esc(verdict)
        if "&" in tier or "<" in tier or ">" in tier:
            tier = _esc(tier)
        _append(
            f'<tr data-group="{grp}">\n'
            f'  <td class="mono">#{idx}</td>\n'
            f'  <td class="mono ts">{ts}</td>\n'
            f'  <td><span class="kind-pill">{tool}</span></td>\n'
            f'  <td><span class="badge {bcls}">{btxt}</span></td>\n'
            f'  <td class="mono">{verdict}</td>\n'
            f'  <td class="mono">{tier}</td>\n'
            f'  <td class="dur-cell">\n'
            f'    <div class="dur-val mono">{dur:.1f} ms</div>\n'
            f'    <div class="bar-track"><div class="bar-fill {bcls}" style="width:{pct:.1f}%"></div></div>\n'
            f'  </td>\n'
            f'  <td><details><summary>Inspect JSON</summary><pre class="json-pre">{sanitized}</pre></details></td>\n'
            f'</tr>'
        )

    summary = {
        "total_events": total,
        "ok_count": ok_count,
        "blocked_or_failed_count": blocked_count,
        "estop_count": estop_count,
        "one_time_auth_events": one_time_count,
        "danger_confirmation_events": danger_confirm_count,
        "undo_events": undo_count,
    }

    tbody = "\n".join(rows) if rows else '<tr><td colspan="8" style="text-align:center;color:#94a3b8;padding:24px">No audit entries matched filter.</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
  :root {{ --bg:#0b1120; --panel:#111827; --border:#1f2937; --text:#e5e7eb; --muted:#94a3b8; --pass:#10b981; --fail:#ef4444; --warn:#f59e0b; --estop:#f43f5e; --auth:#38bdf8; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:24px; background:var(--bg); color:var(--text); font-family:system-ui,-apple-system,"Segoe UI",sans-serif; }}
  .wrap {{ max-width:1320px; margin:0 auto; }}
  .hdr {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; padding:18px 22px; background:var(--panel); border:1px solid var(--border); border-radius:12px; }}
  .title {{ font-size:20px; font-weight:700; }}
  .sub {{ color:var(--muted); font-size:13px; margin-top:4px; }}
  .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr)); gap:10px; margin:16px 0; }}
  .card {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:12px 14px; }}
  .card-k {{ font-size:11px; color:var(--muted); text-transform:uppercase; }}
  .card-v {{ font-size:20px; font-weight:700; margin-top:4px; }}
  .filters {{ display:flex; gap:8px; flex-wrap:wrap; margin:12px 0; }}
  .fbtn {{ background:#1e293b; color:#e2e8f0; border:1px solid #334155; border-radius:8px; padding:6px 12px; font-size:12px; font-weight:600; cursor:pointer; }}
  .fbtn.active {{ background:#0284c7; border-color:#38bdf8; color:#fff; }}
  table {{ width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--border); border-radius:12px; overflow:hidden; }}
  th, td {{ text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); vertical-align:top; font-size:12px; }}
  th {{ color:var(--muted); text-transform:uppercase; font-size:11px; background:#0f172a; }}
  .mono {{ font-family:ui-monospace,Consolas,monospace; }}
  .ts {{ white-space:nowrap; color:#94a3b8; }}
  .kind-pill {{ display:inline-block; padding:2px 8px; border-radius:6px; background:#1e293b; color:#38bdf8; font-family:Consolas,monospace; font-size:11px; font-weight:600; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; }}
  .badge-pass {{ background:rgba(16,185,129,.18); color:#34d399; }}
  .badge-fail {{ background:rgba(239,68,68,.18); color:#f87171; }}
  .badge-warn {{ background:rgba(245,158,11,.18); color:#fbbf24; }}
  .badge-estop {{ background:rgba(244,63,94,.25); color:#fb7185; }}
  .badge-auth {{ background:rgba(56,189,248,.18); color:#38bdf8; }}
  .dur-cell {{ width:145px; }}
  .bar-track {{ height:6px; background:#1f2937; border-radius:999px; overflow:hidden; margin-top:4px; }}
  .bar-fill {{ height:100%; }}
  .bar-fill.badge-pass {{ background:var(--pass); }}
  .bar-fill.badge-fail {{ background:var(--fail); }}
  .bar-fill.badge-warn {{ background:var(--warn); }}
  .bar-fill.badge-estop {{ background:var(--estop); }}
  .bar-fill.badge-auth {{ background:var(--auth); }}
  details summary {{ cursor:pointer; color:#38bdf8; font-size:11px; }}
  .json-pre {{ margin:6px 0 0; padding:8px; background:#020617; border:1px solid #1e293b; border-radius:8px; max-height:240px; overflow:auto; font-size:11px; color:#cbd5e1; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <div class="title">{html.escape(title)}</div>
      <div class="sub">VeriPane Offline Audit Replay · Generated {html.escape(gen_ts)} · Zero External Assets</div>
    </div>
  </div>
  <div class="cards">
    <div class="card"><div class="card-k">Total Events</div><div class="card-v mono">{summary['total_events']}</div></div>
    <div class="card"><div class="card-k">Passed</div><div class="card-v mono" style="color:#34d399">{summary['ok_count']}</div></div>
    <div class="card"><div class="card-k">Blocked / Failed</div><div class="card-v mono" style="color:#f87171">{summary['blocked_or_failed_count']}</div></div>
    <div class="card"><div class="card-k">One-Time Auth</div><div class="card-v mono" style="color:#38bdf8">{summary['one_time_auth_events']}</div></div>
    <div class="card"><div class="card-k">Danger Confirms</div><div class="card-v mono" style="color:#fbbf24">{summary['danger_confirmation_events']}</div></div>
    <div class="card"><div class="card-k">E-Stops / Undos</div><div class="card-v mono" style="color:#fb7185">{summary['estop_count']} / {summary['undo_events']}</div></div>
  </div>
  <div class="filters">
    <button class="fbtn active" onclick="filterRows('all', this)">All ({summary['total_events']})</button>
    <button class="fbtn" onclick="filterRows('action', this)">Actions</button>
    <button class="fbtn" onclick="filterRows('auth', this)">Auth &amp; Safety</button>
    <button class="fbtn" onclick="filterRows('blocked', this)">Blocked</button>
    <button class="fbtn" onclick="filterRows('estop', this)">E-Stops</button>
  </div>
  <table>
    <thead><tr><th>#</th><th>Timestamp</th><th>Tool</th><th>Status</th><th>Verdict</th><th>Tier</th><th>Latency</th><th>Evidence</th></tr></thead>
    <tbody id="audit-tbody">{tbody}</tbody>
  </table>
</div>
<script>
function filterRows(grp, btn) {{
  document.querySelectorAll('.fbtn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('#audit-tbody tr[data-group]').forEach(tr => {{
    tr.style.display = (grp === 'all' || tr.getAttribute('data-group') === grp) ? '' : 'none';
  }});
}}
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


def write_audit_replay_html(
    out_path: str | Path,
    entries: list[dict[str, Any]],
    *,
    title: str = "VeriPane Audit Replay Timeline",
) -> Path:
    dest = Path(out_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(render_audit_replay_html(entries, title=title), encoding="utf-8")
    return dest
