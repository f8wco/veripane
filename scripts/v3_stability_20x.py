"""VeriPane v3 P0 Stability Gauntlet: 20 consecutive live 3-app end-to-end runs.

Runs 20 varied single-sentence goals across Notepad + Microsoft Edge + Windows Calculator
with strict exact readback verification (zero caching, zero skipped checks).
Logs per-run pass/fail, latency, retries/focus recoveries, and failure causes to JSON.
"""

from __future__ import annotations

import asyncio
import json
import math
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "core_py", ROOT / "brain"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from veripane_brain.auth import AuthorizationManager
from veripane_brain.config import BrainConfig
from veripane_brain.fast_path import CrossAppOrchestrator
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.ipc_client import CoreIpcClient
from veripane_core_py.config import EngineConfig
from veripane_core_py.ipc import CoreEngineServer

# 20 distinct real-world phrasings + distinct payloads (zero repetition/caching!)
GAUNTLET_GOALS = [
    ("01", "在记事本写入「V3Run01」，再用Edge搜索Python，最后用计算器算12*15"),
    ("02", "先记一下「V3Run02」，再上网搜一下上海天气，顺便算算25+17"),
    ("03", "呃那个记事本写「V3Run03」，浏览器搜一下Rust，计算器算37+58"),
    ("04", "把「V3Run04」写进记事本，用Edge搜Windows，算一下144/12"),
    ("05", "打开记事本写「V3Run05」，去必应查人工智能，再算91-24"),
    ("06", "记事本写入「V3Run06」；搜一下DXGI；算128*64"),
    ("07", "先算个96除以8，再把「V3Run07」记进记事本，最后浏览器搜GitHub"),
    ("08", "帮我留一句「V3Run08」，网上搜搜Linux，顺便算45*12"),
    ("09", "打开记事本输入「V3Run09」，Edge搜索MCP，计算器算250-75"),
    ("10", "记下来「V3Run10」，搜一下CUDA，算一下19*5"),
    ("11", "记事本写「V3Run11」，浏览器查查TypeScript，计算器算600/25"),
    ("12", "麻烦记一下「V3Run12」，上网搜北京天气，再算88+12"),
    ("13", "在记事本写入「V3Run13」，用Edge搜索OpenAI，最后算7*8"),
    ("14", "把「V3Run14」存进记事本，必应搜一下Docker，算15*15"),
    ("15", "记一笔「V3Run15」，搜一下Kubernetes，计算器算305-48"),
    ("16", "记事本输入「V3Run16」，浏览器搜索Markdown，算36+64"),
    ("17", "先算二十五加三十五，再在记事本写「V3Run17」，最后Edge搜SQLite"),
    ("18", "记一下「V3Run18」，网上查查PostgreSQL，算一下120/4"),
    ("19", "记事本写入「V3Run19」，用Edge搜索WebSocket，计算器算54+46"),
    ("20", "在记事本写「V3Run20」，浏览器搜一下ONNX，最后算一下16*16"),
]


def _stats(vals: list[float]) -> dict:
    if not vals:
        return {"n": 0, "p50_ms": 0.0, "p95_ms": 0.0, "mean_ms": 0.0, "min_ms": 0.0, "max_ms": 0.0}
    o = sorted(vals)
    p95 = o[min(len(o) - 1, max(0, math.ceil(0.95 * len(o)) - 1))]
    return {
        "n": len(o),
        "p50_ms": round(statistics.median(o), 1),
        "p95_ms": round(p95, 1),
        "mean_ms": round(statistics.mean(o), 1),
        "min_ms": round(o[0], 1),
        "max_ms": round(o[-1], 1),
    }


async def run_gauntlet() -> dict:
    # Clean slate for Notepad & Calculator (never touch user's personal Edge!)
    subprocess.run(["taskkill", "/F", "/IM", "CalculatorApp.exe"], capture_output=True)
    subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)
    await asyncio.sleep(0.3)

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.agent.dry_run = False
    core_cfg = EngineConfig(
        host="127.0.0.1",
        port=0,
        auth_token=cfg.ipc.token,
        dry_run=False,
        enable_hooks=False,
        enable_overlay=True,
        max_fps=10,
        scale_width=1280,
    )
    server = CoreEngineServer(core_cfg)
    port = await server.start()
    cfg.ipc.port = port
    ipc = CoreIpcClient(cfg.ipc)
    await ipc.connect()

    auth = AuthorizationManager()
    grant = auth.open_session(
        client_name="v3_stability_gauntlet",
        allowed_apps=["msedge.exe", "notepad.exe", "CalculatorApp.exe"],
        ttl_sec=600,
    )
    gatekeeper = PreActionGatekeeper(cfg.safety, auth_manager=auth)
    orch = CrossAppOrchestrator(config=cfg, ipc=ipc, auth_manager=auth, gatekeeper=gatekeeper)

    runs: list[dict] = []
    t_all = time.perf_counter()
    try:
        for run_id, goal in GAUNTLET_GOALS:
            t0 = time.perf_counter()
            res = await orch.execute_goal(goal, session_id=grant.session_id)
            dt = round((time.perf_counter() - t0) * 1000.0, 1)
            sub_map = {
                s.kind: {
                    "passed": s.passed,
                    "status": s.status,
                    "duration_ms": s.duration_ms,
                    "readback": s.readback,
                    "blocked_reason": s.blocked_reason,
                    "details": s.details,
                }
                for s in res.subtasks
            }
            entry = {
                "run": run_id,
                "goal": goal,
                "all_passed": res.all_passed,
                "total_ms": dt,
                "completed": res.completed_count,
                "planned": res.planned_count,
                "reason": res.reason,
                "subtasks": sub_map,
            }
            runs.append(entry)
            mark = "PASS" if res.all_passed else "FAIL"
            np_ms = sub_map.get("notepad_write", {}).get("duration_ms", 0)
            ed_ms = sub_map.get("edge_search", {}).get("duration_ms", 0)
            ca_ms = sub_map.get("calculator_eval", {}).get("duration_ms", 0)
            ed_det = sub_map.get("edge_search", {}).get("details", {})
            print(
                f"[{mark}] Run {run_id}/20 | total={dt:6.1f}ms (np={np_ms:.0f} edge={ed_ms:.0f}[nav={ed_det.get('nav_attempts',0)},rec={ed_det.get('focus_recoveries',0)}] calc={ca_ms:.0f})"
                + ("" if res.all_passed else f" | FAIL_REASON={res.reason}"),
                flush=True,
            )
            await asyncio.sleep(0.15)
    finally:
        auth.revoke_session(grant.session_id)
        await ipc.close()
        await server.stop()
        subprocess.run(["taskkill", "/F", "/IM", "CalculatorApp.exe"], capture_output=True)
        subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)

    passed_runs = [r for r in runs if r["all_passed"]]
    failed_runs = [r for r in runs if not r["all_passed"]]
    edge_retries = sum(
        1 for r in runs if (r["subtasks"].get("edge_search", {}).get("details", {}).get("nav_attempts", 1) > 1)
    )
    edge_focus_rec = sum(
        int(r["subtasks"].get("edge_search", {}).get("details", {}).get("focus_recoveries", 0)) for r in runs
    )
    np_retries = sum(
        1 for r in runs if (r["subtasks"].get("notepad_write", {}).get("details", {}).get("attempts", 1) > 1)
    )
    calc_retries = sum(
        1 for r in runs if (r["subtasks"].get("calculator_eval", {}).get("details", {}).get("attempts", 1) > 1)
    )

    report = {
        "timestamp_ms": int(time.time() * 1000),
        "total_runs": len(runs),
        "passed_runs": len(passed_runs),
        "failed_runs": len(failed_runs),
        "pass_rate_pct": round(100.0 * len(passed_runs) / max(1, len(runs)), 1),
        "wall_clock_total_sec": round(time.perf_counter() - t_all, 1),
        "all_runs_ms": _stats([r["total_ms"] for r in runs]),
        "passed_runs_ms": _stats([r["total_ms"] for r in passed_runs]),
        "notepad_ms": _stats([r["subtasks"]["notepad_write"]["duration_ms"] for r in runs if "notepad_write" in r["subtasks"]]),
        "edge_ms": _stats([r["subtasks"]["edge_search"]["duration_ms"] for r in runs if "edge_search" in r["subtasks"]]),
        "calculator_ms": _stats([r["subtasks"]["calculator_eval"]["duration_ms"] for r in runs if "calculator_eval" in r["subtasks"]]),
        "recoveries": {
            "edge_nav_retries": edge_retries,
            "edge_focus_recoveries": edge_focus_rec,
            "notepad_retries": np_retries,
            "calculator_retries": calc_retries,
        },
        "failures": [
            {"run": r["run"], "goal": r["goal"], "reason": r["reason"], "subtasks": r["subtasks"]}
            for r in failed_runs
        ],
        "runs": runs,
    }
    out_path = ROOT / "logs" / "v3_stability_20x.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\n=== SUMMARY ===")
    print(
        json.dumps(
            {k: v for k, v in report.items() if k != "runs"},
            ensure_ascii=False,
            indent=2,
        )
    )
    return report


if __name__ == "__main__":
    asyncio.run(run_gauntlet())
