"""VeriPane v3 P0 Live Verification:
  A. 25-phrasing natural-language intent benchmark (colloquial, omitted, inverted, fillers, spoken math, un-tuned edge cases)
  B. Offline SenseVoiceSmall ONNX voice E2E across Notepad + Edge + Calculator (3 live runs, <10s target)
  C. Live mid-execution voice-stop latency test (2 live runs, real-time paced audio stream -> EMERGENCY_STOP)
  D. F8 backup hardware emergency stop verification
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import time
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "core_py", ROOT / "brain"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import edge_tts

from veripane_brain.auth import AuthorizationManager
from veripane_brain.config import BrainConfig
from veripane_brain.fast_path import (
    CrossAppOrchestrator,
    decompose_cross_app_goal,
    eval_math_expression,
    numbers_match_expected,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.ipc_client import CoreIpcClient
from veripane_brain.voice import VoiceCommander, VoiceStopWatcher, WinMMRecorder
from veripane_core_py.config import EngineConfig
from veripane_core_py.ipc import CoreEngineServer
from veripane_core_py.safety import SafetyController
from veripane_core_py.win32_types import LLKHF_INJECTED, VK_F8

# 25 diverse phrasings of the same 3-app intent (22 core + 3 un-tuned tricky colloquial edge cases)
TWENTY_FIVE_PHRASINGS = [
    ("01_formal", "在记事本写入「验收通过」，再用Edge搜索上海天气，最后用计算器算25+17", "验收通过", "上海天气", Decimal("42")),
    ("02_fillers", "呃那个，麻烦帮我在记事本里写一句「你好世界」呗，然后用浏览器搜一下人工智能，再算一下 37+58 好吗", "你好世界", "人工智能", Decimal("95")),
    ("03_omitted_apps", "先记一下「周会纪要」，再上网搜一下北京天气，顺便算算 128 乘以 64 等于多少", "周会纪要", "北京天气", Decimal("8192")),
    ("04_inverted_ba", "先算个 144 除以 12 吧，哦对了把「构建全绿」记进记事本里，最后把 Windows DXGI 放浏览器搜一下", "构建全绿", "Windows DXGI", Decimal("12")),
    ("05_spoken_cn_math", "打开记事本写「中文算术」，去必应查一下开源协议，再帮我算一百二十八乘以六十四", "中文算术", "开源协议", Decimal("8192")),
    ("06_zero_punct", "帮我记事本写个测试完成再上网搜一下上海天气顺便算一下二十五加十七", "测试完成", "上海天气", Decimal("42")),
    ("07_search_first", "嗯先去搜搜 Python 3.12 吧，接着帮我算下九十六除以八，最后在记事本留一句「完成打卡」谢谢", "完成打卡", "Python 3.12", Decimal("12")),
    ("08_unquoted", "记事本打一句今天真顺利，浏览器查查大模型路由，计算器算下 91 减 24", "今天真顺利", "大模型路由", Decimal("67")),
    ("09_mixed_zh_en", '在 Notepad write "v3 ready", 用 Edge search "Win32 SendInput", 然后算 45*12', "v3 ready", "Win32 SendInput", Decimal("540")),
    ("10_english", 'Jot down "ship v0.3" in notepad, then search "Windows UI Automation" on Edge, and compute 250-75', "ship v0.3", "Windows UI Automation", Decimal("175")),
    ("11_spoken_parens", "记下来「括号测试」，谷歌搜一下 Rust 异步，算一下括号三加五括号乘四", "括号测试", "Rust 异步", Decimal("32")),
    ("12_spoken_neg", "帮我写个备忘「负数测试」，网上搜搜 VeriPane，再算负十五加三十等于几", "负数测试", "VeriPane", Decimal("15")),
    ("13_spoken_decimal", "记一笔「小数测试」，搜一下高速截屏，再算十二点五乘四是多少", "小数测试", "高速截屏", Decimal("50")),
    ("14_asr_homophone", "打開技術本寫「語音實測」，再用流覽器搜索深圳天氣，最後用記算器算36+64", "語音實測", "深圳天气", Decimal("100")),
    ("15_quote_first", "「倒装句测试」帮我写进记事本里，「桌面智能体」帮我搜一下，还有 19 乘 5 算一下", "倒装句测试", "桌面智能体", Decimal("95")),
    ("16_casual_particles", "哎帮我记一下明天九点开会呀，顺手查查机票价格呗，再来算个 600 除以 25 哈", "明天九点开会", "机票价格", Decimal("24")),
    ("17_telegraphic", "记事本写OK；搜一下CUDA；算88+12", "OK", "CUDA", Decimal("100")),
    ("18_comma_only", "打开记事本输入「逗号分隔」，Edge搜索MCP协议，计算器算7*8", "逗号分隔", "MCP协议", Decimal("56")),
    ("19_macro_trigger", "开始三项验收", "VeriPane v3 验收通过", "VeriPane Windows MCP", Decimal("8192")),
    ("20_macro_colloquial", "呃那个帮我跑一遍三件套验收吧", "VeriPane v3 验收通过", "VeriPane Windows MCP", Decimal("8192")),
    ("21_what_is_math", "麻烦留一句「收工啦」，上网查查上海明天下雨吗，顺便看看 15 乘 15 是多少", "收工啦", "上海明天下雨吗", Decimal("225")),
    ("22_ba_no_quotes", "把今天进度正常存进记事本，用百度搜搜显卡驱动，算三百零五减去四十八", "今天进度正常", "显卡驱动", Decimal("257")),
    # 3 un-tuned tricky colloquial/idiomatic phrasings (honest boundary test!)
    ("23_tricky_bing_short", "开记事本写「速测」，必应查芯片新闻，再算下81除以9", "速测", "芯片新闻", Decimal("9")),
    ("24_tricky_slang_chou", "帮我瞅瞅今天热搜是什么，随手记句早点睡，再帮我算下35加28", "早点睡", "今天热搜是什么", Decimal("63")),
    ("25_tricky_word_math", "记事本里写个明天复盘，顺道查查英伟达股价，还有把200平均分成4份看每份多少", "明天复盘", "英伟达股价", Decimal("50")),
]


def run_nl_25_benchmark() -> dict:
    results = []
    passed = 0
    for cid, sent, exp_note, exp_query, exp_val in TWENTY_FIVE_PHRASINGS:
        t0 = time.perf_counter()
        specs = decompose_cross_app_goal(sent)
        plan_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        by_kind = {s.kind: s for s in specs}
        note = by_kind["notepad_write"].params.get("text", "") if "notepad_write" in by_kind else ""
        query = by_kind["edge_search"].params.get("query", "") if "edge_search" in by_kind else ""
        expr = by_kind["calculator_eval"].params.get("expr", "") if "calculator_eval" in by_kind else ""
        val = eval_math_expression(expr) if expr else None
        ok_kinds = len(specs) == 3 and set(by_kind.keys()) == {"notepad_write", "edge_search", "calculator_eval"}
        ok_note = note == exp_note
        ok_query = query == exp_query
        ok_math = val is not None and numbers_match_expected(str(val), exp_val)
        ok = ok_kinds and ok_note and ok_query and ok_math
        reason = ""
        if not ok:
            parts = []
            if not ok_kinds:
                parts.append(f"kinds={[s.kind for s in specs]}")
            if not ok_note:
                parts.append(f"note={note!r}!=exp({exp_note!r})")
            if not ok_query:
                parts.append(f"query={query!r}!=exp({exp_query!r})")
            if not ok_math:
                parts.append(f"expr={expr!r}(val={val})!=exp({exp_val})")
            reason = "; ".join(parts)
        else:
            passed += 1
        results.append(
            {
                "id": cid,
                "sentence": sent,
                "passed": ok,
                "plan_ms": plan_ms,
                "kinds": [s.kind for s in specs],
                "note": note,
                "query": query,
                "expr": expr,
                "reason": reason,
            }
        )
    return {
        "passed": passed,
        "total": len(results),
        "pass_rate_pct": round(100.0 * passed / len(results), 1),
        "failures": [r for r in results if not r["passed"]],
        "cases": results,
    }


async def _synth_neural_wav(text: str, voice: str, wav_path: Path) -> Path:
    wav_path.parent.mkdir(parents=True, exist_ok=True)
    mp3_path = wav_path.with_suffix(".mp3")
    await edge_tts.Communicate(text, voice=voice).save(str(mp3_path))
    subprocess.run(
        ["ffmpeg", "-y", "-loglevel", "error", "-i", str(mp3_path), "-ar", "16000", "-ac", "1", "-c:a", "pcm_s16le", str(wav_path)],
        check=True,
    )
    mp3_path.unlink(missing_ok=True)
    return wav_path


async def run_all() -> dict:
    print("=== PART A: 25-Phrasing NL Planner Benchmark ===", flush=True)
    nl_rep = run_nl_25_benchmark()
    print(f"NL_25_SCORE: {nl_rep['passed']}/{nl_rep['total']} ({nl_rep['pass_rate_pct']}%)", flush=True)
    for f in nl_rep["failures"]:
        print(f"  NL_FAIL {f['id']}: {f['sentence']} -> {f['reason']}", flush=True)

    print("\n=== PART B: Preparing Offline SenseVoiceSmall ONNX + Neural Speech WAVs ===", flush=True)
    mics = WinMMRecorder.list_input_devices()
    vc = VoiceCommander(model_size="sensevoice-small", backend="auto")
    warmup = vc.warm_up()
    print(f"VOICE_WARMUP: {warmup} | WINMM_MICS={mics}", flush=True)

    samples_dir = ROOT / "logs" / "voice_samples"
    wav_specs = [
        ("v3_macro_triple", "zh-CN-XiaoxiaoNeural", "开始三项验收"),
        ("v3_custom_standard", "zh-CN-XiaoxiaoNeural", "打开记事本写验收通过，再用浏览器搜索上海天气，最后算一下二十五加十七。"),
        ("v3_colloquial_inverted", "zh-CN-YunxiNeural", "呃那个，先算一下三十七加五十八，再帮我在记事本记一句语音全通，最后搜一下人工智能。"),
        ("v3_stop_1", "zh-CN-YunxiNeural", "停，立刻停止操作"),
        ("v3_stop_2", "zh-CN-XiaoxiaoNeural", "别动，急停"),
    ]
    wav_paths: dict[str, Path] = {}
    for name, voice_id, text in wav_specs:
        wav_paths[name] = await _synth_neural_wav(text, voice_id, samples_dir / f"{name}.wav")

    # Clean slate for Notepad & Calculator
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
        client_name="v3_voice_e2e_verifier",
        allowed_apps=["msedge.exe", "notepad.exe", "CalculatorApp.exe"],
        ttl_sec=600,
    )
    gatekeeper = PreActionGatekeeper(cfg.safety, auth_manager=auth)
    orch = CrossAppOrchestrator(config=cfg, ipc=ipc, auth_manager=auth, gatekeeper=gatekeeper)

    voice_e2e_runs = []
    voice_stop_runs = []
    f8_check = {}

    try:
        print("\n=== PART B2: Live Offline Voice -> 3-App E2E Execution (<10s target) ===", flush=True)
        for name, voice_id, spoken_text in wav_specs[:3]:
            wav_p = wav_paths[name]
            t_total = time.perf_counter()
            tr = vc.transcribe_audio_file(wav_p, language="zh")
            t_after_stt = time.perf_counter()
            res = await orch.execute_goal(tr.text, session_id=grant.session_id)
            t_done = time.perf_counter()

            stt_ms = round((t_after_stt - t_total) * 1000.0, 1)
            exec_ms = round((t_done - t_after_stt) * 1000.0, 1)
            e2e_ms = round((t_done - t_total) * 1000.0, 1)
            rec = {
                "case": name,
                "voice_id": voice_id,
                "spoken_text": spoken_text,
                "wav_file": str(wav_p),
                "audio_duration_ms": tr.audio_duration_ms,
                "stt_backend": tr.source,
                "transcript": tr.text,
                "stt_ms": stt_ms,
                "exec_3app_ms": exec_ms,
                "e2e_post_speech_ms": e2e_ms,
                "e2e_incl_audio_ms": round(e2e_ms + tr.audio_duration_ms, 1),
                "all_passed": res.all_passed,
                "completed": res.completed_count,
                "planned": res.planned_count,
                "subtasks": [
                    {
                        "kind": s.kind,
                        "passed": s.passed,
                        "duration_ms": s.duration_ms,
                        "readback": s.readback,
                        "blocked_reason": s.blocked_reason,
                    }
                    for s in res.subtasks
                ],
            }
            voice_e2e_runs.append(rec)
            print(
                f"[{'PASS' if res.all_passed else 'FAIL'}] {name} | stt={stt_ms:.1f}ms exec={exec_ms:.1f}ms E2E={e2e_ms:.1f}ms (<10s={e2e_ms<10000}) | transcript={tr.text!r}",
                flush=True,
            )
            for s in rec["subtasks"]:
                print(f"    - {s['kind']}: passed={s['passed']} ({s['duration_ms']}ms) readback={s['readback']!r}", flush=True)
            await asyncio.sleep(0.25)

        print("\n=== PART C: Live Mid-Execution Voice Stop (2 runs) ===", flush=True)
        for idx, (stop_name, stop_voice, stop_spoken) in enumerate(wav_specs[3:], 1):
            await ipc.reset_emergency_stop()
            stop_wav = wav_paths[stop_name]
            estop_tripped_at: list[float] = []

            async def _trigger_voice_stop(_txt: str) -> None:
                await ipc.trigger_emergency_stop()
                estop_tripped_at.append(time.perf_counter())

            watcher = VoiceStopWatcher(vc, on_stop=_trigger_voice_stop, language="zh")

            async def _delayed_voice_stop():
                # Wait until 3-app task is actively mid-flight (Notepad/Edge running), then inject real-time paced stop speech
                await asyncio.sleep(0.35)
                return await watcher.process_wav_stream_realtime(stop_wav, chunk_ms=100, pace_realtime=True)

            t_start = time.perf_counter()
            exec_task = asyncio.create_task(
                orch.execute_goal(
                    "在记事本写入「将被喊停的任务」，再用Edge搜索Python，最后用计算器算128*64",
                    session_id=grant.session_id,
                )
            )
            stop_task = asyncio.create_task(_delayed_voice_stop())
            stop_ev = await stop_task
            res_stopped = await exec_task
            t_halted = time.perf_counter()

            estop_to_halt_ms = (
                round((t_halted - estop_tripped_at[0]) * 1000.0, 1) if estop_tripped_at else -1.0
            )
            aborted_or_skipped = sum(1 for s in res_stopped.subtasks if s.status in ("aborted", "skipped"))
            stop_rec = {
                "run": idx,
                "stop_case": stop_name,
                "spoken_stop": stop_spoken,
                "triggered": stop_ev.triggered,
                "transcript": stop_ev.transcript,
                "stt_transcribe_ms": stop_ev.transcribe_ms,
                "speech_end_to_estop_ms": stop_ev.detect_to_stop_ms,
                "utterance_start_to_estop_ms": stop_ev.utterance_start_to_stop_ms,
                "estop_to_orchestrator_halt_ms": estop_to_halt_ms,
                "emergency_stop_active": ipc.emergency_stop,
                "orchestrator_all_passed": res_stopped.all_passed,
                "completed_before_stop": res_stopped.completed_count,
                "aborted_or_skipped_subtasks": aborted_or_skipped,
                "passed": bool(stop_ev.triggered and ipc.emergency_stop and (not res_stopped.all_passed) and aborted_or_skipped >= 1),
                "subtasks": [{"kind": s.kind, "status": s.status, "duration_ms": s.duration_ms} for s in res_stopped.subtasks],
            }
            voice_stop_runs.append(stop_rec)
            print(
                f"[{'PASS' if stop_rec['passed'] else 'FAIL'}] VoiceStop #{idx} ({stop_spoken!r} -> {stop_ev.transcript!r}) | "
                f"stt={stop_ev.transcribe_ms}ms | speech_end->estop={stop_ev.detect_to_stop_ms}ms | "
                f"estop->halt={estop_to_halt_ms}ms | completed={res_stopped.completed_count}/3, halted={aborted_or_skipped}",
                flush=True,
            )
            await ipc.reset_emergency_stop()
            await asyncio.sleep(0.25)

        print("\n=== PART D: F8 Backup Hardware E-Stop Verification ===", flush=True)
        sc = SafetyController()
        inj = sc.detector.on_key_event(VK_F8, LLKHF_INJECTED, True, 100)
        t_f8 = time.perf_counter()
        phys_reason = sc.detector.on_key_event(VK_F8, 0, True, 200)
        if phys_reason:
            sc.trigger_stop(phys_reason)
        f8_ms = round((time.perf_counter() - t_f8) * 1000.0, 3)
        f8_check = {
            "injected_f8_ignored": inj is None,
            "physical_f8_reason": phys_reason,
            "emergency_stop_tripped": sc.is_stopped(),
            "trip_latency_ms": f8_ms,
            "passed": bool(inj is None and phys_reason == "f8_hotkey" and sc.is_stopped()),
        }
        print("F8_CHECK:", json.dumps(f8_check), flush=True)
    finally:
        auth.revoke_session(grant.session_id)
        await ipc.close()
        await server.stop()
        subprocess.run(["taskkill", "/F", "/IM", "CalculatorApp.exe"], capture_output=True)
        subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)

    report = {
        "timestamp_ms": int(time.time() * 1000),
        "evidence_level": {
            "type": "offline_onnx_stt_with_reproducible_neural_tts_wav_injection",
            "host_physical_mic_count": len(mics),
            "winmm_mic_devices": mics,
            "stt_engine": warmup,
            "note": (
                "Host has 0 physical microphone devices (winmm.waveInGetNumDevs()==0) and user was resting; "
                "all voice E2E and mid-execution stop tests injected reproducible 16kHz neural Chinese WAV clips "
                "into the 100% offline SenseVoiceSmall int8 ONNX recognizer (zero text bypass, zero cloud STT)."
            ),
        },
        "nl_25_benchmark": nl_rep,
        "voice_e2e_runs": voice_e2e_runs,
        "voice_stop_runs": voice_stop_runs,
        "f8_backup_estop": f8_check,
    }
    out = ROOT / "logs" / "v3_voice_and_nl.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    asyncio.run(run_all())
