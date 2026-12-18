"""Self-contained offline HTML execution trace report exporter (`veripane run --trace-out <file.html>`).

Generates a single zero-CDN, XSS-escaped, privacy-safe Playwright-style waterfall report
showing every playbook step's action kind, pass/fail/denied/skipped status, timing bar,
safety tier, and expandable JSON grounding/assertion/verification evidence.
"""

from __future__ import annotations

import datetime as _dt
import html
import json
from pathlib import Path
from typing import Any


def _extract_step_duration_ms(step: dict[str, Any]) -> float:
    for key in (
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
        "form_result",
        "window_list_result",
    ):
        sub = step.get(key)
        if isinstance(sub, dict) and isinstance(sub.get("elapsed_ms"), (int, float)):
            return max(0.0, float(sub["elapsed_ms"]))
    gt = step.get("resolved_target") or step.get("grounding")
    if isinstance(gt, dict):
        for k in ("grounding_ms", "elapsed_ms"):
            if isinstance(gt.get(k), (int, float)):
                return max(0.0, float(gt[k]))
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
    """Strips huge base64 blobs so HTML trace reports stay compact and fast to open."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k in ("image_base64", "raw_title"):
                continue
            out[k] = _sanitize_for_trace(v)
        return out
    if isinstance(obj, list):
        return [_sanitize_for_trace(x) for x in obj]
    if isinstance(obj, str) and len(obj) > 2000:
        return obj[:2000] + f"... [truncated {len(obj) - 2000} chars]"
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

    rows_html: list[str] = []
    for idx, step in enumerate(steps):
        step_no = int(step.get("step") or (idx + 1))
        act = step.get("action") if isinstance(step.get("action"), dict) else {}
        kind = str(act.get("kind") or "unknown")
        badge_txt, badge_cls = _step_badge(step)
        tier = str(step.get("tier") or "")
        msg = str(step.get("message") or "")
        dur = step_durs[idx]
        pct = min(100.0, max(2.0 if dur > 0 else 0.0, (dur / bar_scale) * 100.0))
        detail_json = json.dumps(_sanitize_for_trace(step), ensure_ascii=False, indent=2)
        rows_html.append(
            f"""<tr>
  <td class="mono">#{step_no}</td>
  <td><span class="kind-pill">{html.escape(kind)}</span></td>
  <td><span class="badge {badge_cls}">{html.escape(badge_txt)}</span></td>
  <td class="mono">{html.escape(tier)}</td>
  <td class="dur-cell">
    <div class="dur-val mono">{dur:.1f} ms</div>
    <div class="bar-track"><div class="bar-fill {badge_cls}" style="width:{pct:.1f}%"></div></div>
  </td>
  <td>
    <div class="msg">{html.escape(msg)}</div>
    <details><summary>Inspect JSON evidence</summary><pre class="json-pre">{html.escape(detail_json)}</pre></details>
  </td>
</tr>"""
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
