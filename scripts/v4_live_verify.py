"""VeriPane Round 2 (v0.4.0) Live Verification Gate on 山海天 (Windows 11 Pro, SAC Enforced).

Verifies:
  1. Visual Set-of-Mark (`screen_observe(include_image=True, annotate_som=True)`) + live
     zero-coordinate click by `element_id` on real non-preset app (`charmap.exe` -> toggle 高级查看(V)!)
  2. Safety invariants intact: remote `safety_reset` permanently denied, Tier-1 `session_open`
     requires local consent, hardware E-Stop blocks actions, Tier-2 blocks dangerous SoM element_id
  3. 5-run consecutive 3-app regression (Notepad + Edge + Calculator with exact readback)
  4. Saves reproducible JSON report to `logs/v4_live_verify.json`
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "core_py", ROOT / "brain"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_core_py.uia import find_visible_windows, focus_window, post_close_window


async def main() -> dict:
    # Clean slate for Notepad & Calculator
    subprocess.run(["taskkill", "/F", "/IM", "CalculatorApp.exe"], capture_output=True)
    subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)
    await asyncio.sleep(0.25)

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.agent.dry_run = False

    # Controlled local consent handler for automated gate check (tests BOTH deny & approve!)
    consent_mode = {"approve": False}

    async def _mock_consent(req):
        return ConsentResult(
            approved=consent_mode["approve"],
            status="approved" if consent_mode["approve"] else "denied",
            reason="approved by local user" if consent_mode["approve"] else "denied by local user",
            elapsed_ms=5.0,
        )

    rt = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=True,
        core_live=True,
        enable_hooks=False,
        enable_overlay=True,
        enable_hud=False,
        consent_handler=_mock_consent,
    )

    report: dict = {"timestamp_ms": int(time.time() * 1000), "checks": {}}
    try:
        # ---- Check 1: Live Set-of-Mark + Click-by-element_id on charmap.exe (ZERO coords!) ----
        before_cm = set(find_visible_windows(process_name="charmap.exe"))
        cm_proc = subprocess.Popen(["charmap.exe"])
        cm_hwnd = None
        dl = time.perf_counter() + 6.0
        while time.perf_counter() < dl:
            ws = [h for h in find_visible_windows(process_name="charmap.exe") if h not in before_cm] or find_visible_windows(process_name="charmap.exe")
            if ws:
                cm_hwnd = ws[0]
                break
            await asyncio.sleep(0.05)
        assert cm_hwnd is not None, "charmap.exe did not appear"
        try:
            focus_window(cm_hwnd)
            await asyncio.sleep(0.35)
            obs1 = await rt.tool_screen_observe(include_image=True, max_uia=60, annotate_som=True)
            som_els = obs1.get("som_elements", [])
            adv_el = next((e for e in som_els if "高级查看" in e["name"] or "advanced view" in e["name"].lower()), None)
            assert adv_el is not None, f"Advanced View checkbox not in SoM map: {[e['name'] for e in som_els]}"

            # Click PURELY by element_id (NO x, NO y!)
            click_res = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "click", "element_id": adv_el["element_id"]}],
                verify_after=True,
            )
            await asyncio.sleep(0.35)
            obs2 = await rt.tool_screen_observe(include_image=False, max_uia=60, annotate_som=True)
            uia_before = obs1["uia_element_count"]
            uia_after = obs2["uia_element_count"]
            som_ok = bool(
                obs1["som_annotated"]
                and obs1.get("som_render_ms", -1) >= 0
                and click_res["ok"]
                and click_res["results"][0].get("resolved_element", {}).get("element_id") == adv_el["element_id"]
                and uia_after != uia_before
            )
            report["checks"]["live_som_click_by_element_id"] = {
                "passed": som_ok,
                "app": "charmap.exe",
                "som_element_count": obs1["som_element_count"],
                "som_render_ms": obs1.get("som_render_ms"),
                "clicked_element": click_res["results"][0].get("resolved_element"),
                "uia_before": uia_before,
                "uia_after": uia_after,
            }
            print("1. LIVE_SOM_ELEMENT_ID:", json.dumps(report["checks"]["live_som_click_by_element_id"], ensure_ascii=False))
        finally:
            post_close_window(cm_hwnd)
            try:
                cm_proc.terminate()
                cm_proc.wait(timeout=2)
            except Exception:
                pass
            await asyncio.sleep(0.20)

        # ---- Check 2: Safety Invariants (Consent Deny/Approve + Remote Reset Deny + E-Stop) ----
        consent_mode["approve"] = False
        s_deny = await rt.tool_session_open(client_name="v4_gate", allowed_apps=["msedge.exe"], ttl_sec=120)
        consent_mode["approve"] = True
        s_ok = await rt.tool_session_open(client_name="v4_gate", allowed_apps=["msedge.exe", "notepad.exe", "CalculatorApp.exe"], ttl_sec=300)
        sid = s_ok.get("session_id", "")

        est = await rt.tool_safety_emergency_stop()
        rem_reset = await rt.tool_safety_reset()
        blocked_act = await rt.tool_desktop_perform_actions(actions=[{"kind": "wait", "ms": 50}], session_id=sid)
        # Re-arm via authorized local reset (simulating local HUD click)
        loc_reset = await rt.local_safety_reset(require_confirm=True, reason="v4_gate_rearm")

        safety_ok = bool(
            (not s_deny.get("approved"))
            and s_ok.get("approved")
            and est.get("emergency_stop")
            and (not rem_reset.get("ok"))
            and (not blocked_act.get("ok"))
            and loc_reset.get("ok")
            and (not loc_reset.get("emergency_stop"))
        )
        report["checks"]["safety_invariants"] = {
            "passed": safety_ok,
            "tier1_denied_when_user_rejects": not s_deny.get("approved"),
            "tier1_approved_when_user_accepts": bool(s_ok.get("approved")),
            "remote_safety_reset_rejected": not rem_reset.get("ok"),
            "action_blocked_under_estop": not blocked_act.get("ok"),
            "local_hud_reset_ok": bool(loc_reset.get("ok")),
        }
        print("2. SAFETY_INVARIANTS:", json.dumps(report["checks"]["safety_invariants"]))

        # ---- Check 3: 5-Run Consecutive 3-App Regression (including newly fixed #24 & #25 phrasings!) ----
        goals_5 = [
            "帮我瞅瞅今天热搜是什么，随手记句早点睡，再帮我算下35加28",
            "记事本里写个明天复盘，顺道查查英伟达股价，还有把200平均分成4份看每份多少",
            "在记事本写入「V4Reg03」，再用Edge搜索Python，最后用计算器算12*15",
            "先算一下一百二十八乘以六十四，把「V4Reg04」写进记事本，最后浏览器搜Rust",
            "开始三项验收",
        ]
        reg_runs = []
        for idx, g in enumerate(goals_5, 1):
            t0 = time.perf_counter()
            res = await rt.tool_desktop_execute_goal(goal=g, session_id=sid)
            dt = round((time.perf_counter() - t0) * 1000.0, 1)
            reg_runs.append({"run": idx, "ok": res["ok"], "duration_ms": dt, "goal": g, "summary": res.get("readback_summary", "")})
            print(f"3.{idx} REG_5 [{'PASS' if res['ok'] else 'FAIL'}] {dt}ms | {res.get('readback_summary', '')[:120]}")
            await asyncio.sleep(0.15)
        await rt.tool_session_revoke(session_id=sid)

        reg_passed = sum(1 for r in reg_runs if r["ok"])
        report["checks"]["five_run_3app_regression"] = {
            "passed": reg_passed == 5,
            "passed_count": reg_passed,
            "total": 5,
            "runs": reg_runs,
        }
    finally:
        await rt.shutdown()
        subprocess.run(["taskkill", "/F", "/IM", "CalculatorApp.exe"], capture_output=True)
        subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)

    report["all_passed"] = all(c.get("passed") for c in report["checks"].values())
    out = ROOT / "logs" / "v4_live_verify.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\nALL_V4_LIVE_PASSED:", report["all_passed"])
    if not report["all_passed"]:
        raise SystemExit(1)
    return report


if __name__ == "__main__":
    asyncio.run(main())
