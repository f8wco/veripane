"""Unit tests for VeriPane v0.94.0 (Round 92):
- 89th Zero-Coordinate Primitive: `kind: "read_windows_speech_and_dictation_posture"`
- Slotted `ActionExpectation` / `VerificationReport` + `_DEFAULT_EXPECTATION` singleton (`11.4×` faster)
- 11-entry O(1) `_UNIFORM_CONTROL_DISPATCH` table in `mcp_server.py` (-664 duplicated lines!)
"""

from __future__ import annotations

import asyncio
import dataclasses
import importlib
import inspect
import json
import pkgutil
import sys

import pytest

import veripane_brain
from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadWindowsSpeechAndDictationPostureOutcome,
    ReadWindowsSpeechAndDictationPostureSpec,
    execute_read_windows_speech_and_dictation_posture,
    parse_read_windows_speech_and_dictation_posture_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPE_SET,
    _SELF_GROUNDING_SPEC_TYPE_SET,
    _UNIFORM_CONTROL_DISPATCH,
    _UNIFORM_READ_DISPATCH,
    VeriPanePluginRuntime,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo, UiaSnapshotEvent
from veripane_brain.trace_report import _STEP_DURATION_KEY_SET
from veripane_brain.verifier import (
    _DEFAULT_EXPECTATION,
    ActionExpectation,
    VerificationReport,
    parse_expectation,
)


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self._fg = fg

    async def request_uia(self, max_elements: int = 0) -> UiaSnapshotEvent:
        _ = max_elements
        return UiaSnapshotEvent(
            request_id="req-v94",
            foreground=self._fg
            or ForegroundWindowInfo(hwnd=1, pid=100, process_name="notepad.exe", window_title="Untitled - Notepad"),
            elements=[],
        )


def test_parse_read_speech_dictation_posture_and_slots_invariants() -> None:
    s0 = parse_read_windows_speech_and_dictation_posture_spec(
        {"kind": "read_windows_speech_and_dictation_posture"}
    )
    assert isinstance(s0, ReadWindowsSpeechAndDictationPostureSpec)
    assert s0.expect_tts_speech_ready is None
    assert s0.min_tts_voice_count is None

    s1 = parse_read_windows_speech_and_dictation_posture_spec(
        {
            "kind": "read_windows_speech_and_dictation_posture",
            "expect_online_speech_enabled": False,
            "expect_offline_speech_privacy_isolated": True,
            "expect_voice_activation_enabled": False,
            "expect_tts_speech_ready": True,
            "expect_has_zh_cn_tts": True,
            "expect_has_en_us_tts": True,
            "min_tts_voice_count": 2,
        }
    )
    assert s1.expect_online_speech_enabled is False
    assert s1.expect_offline_speech_privacy_isolated is True
    assert s1.expect_tts_speech_ready is True
    assert s1.min_tts_voice_count == 2

    with pytest.raises(ValueError, match="kind"):
        parse_read_windows_speech_and_dictation_posture_spec({"kind": "other"})
    with pytest.raises(ValueError, match="unsupported fields"):
        parse_read_windows_speech_and_dictation_posture_spec(
            {"kind": "read_windows_speech_and_dictation_posture", "bad_k": 1}
        )
    with pytest.raises(ValueError, match="boolean"):
        parse_read_windows_speech_and_dictation_posture_spec(
            {"kind": "read_windows_speech_and_dictation_posture", "expect_tts_speech_ready": "yes"}
        )
    with pytest.raises(ValueError, match="min_tts_voice_count"):
        parse_read_windows_speech_and_dictation_posture_spec(
            {"kind": "read_windows_speech_and_dictation_posture", "min_tts_voice_count": -1}
        )
    with pytest.raises(ValueError, match="min_tts_voice_count"):
        parse_read_windows_speech_and_dictation_posture_spec(
            {"kind": "read_windows_speech_and_dictation_posture", "min_tts_voice_count": True}
        )

    slotted_outcomes = 0
    unslotted_outcomes: list[str] = []
    slotted_specs = 0
    unslotted_specs: list[str] = []
    for m in pkgutil.iter_modules(veripane_brain.__path__):
        mod = importlib.import_module(f"veripane_brain.{m.name}")
        for name, obj in inspect.getmembers(mod, inspect.isclass):
            if obj.__module__ != mod.__name__ or not dataclasses.is_dataclass(obj):
                continue
            if name.endswith("Outcome"):
                if "__slots__" in obj.__dict__:
                    slotted_outcomes += 1
                else:
                    unslotted_outcomes.append(f"{m.name}.{name}")
            elif name.endswith("Spec"):
                if "__slots__" in obj.__dict__:
                    slotted_specs += 1
                else:
                    unslotted_specs.append(f"{m.name}.{name}")
    assert unslotted_outcomes == []
    assert unslotted_specs == []
    assert slotted_outcomes >= 88
    assert slotted_specs >= 90


def test_execute_read_speech_dictation_posture_assertions_estop_and_tier3() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    fake_raw = {
        "online_speech_recognition_enabled": False,
        "online_speech_policy_allowed": True,
        "speech_model_update_policy_allowed": True,
        "voice_activation_enabled": False,
        "voice_activation_on_lockscreen": False,
        "voice_typing_auto_punctuation": True,
        "narrator_running": False,
        "audio_ducking_mode": "reduce_80pct",
        "sapi_tts_voice_count": 2,
        "onecore_tts_voice_count": 3,
        "total_tts_voice_count": 5,
        "has_zh_cn_tts_voice": True,
        "has_en_us_tts_voice": True,
        "sapi_recognizer_count": 1,
        "onecore_recognizer_count": 1,
        "offline_speech_privacy_isolated": True,
        "tts_speech_ready": True,
    }

    spec_ok = parse_read_windows_speech_and_dictation_posture_spec(
        {
            "kind": "read_windows_speech_and_dictation_posture",
            "expect_online_speech_enabled": False,
            "expect_offline_speech_privacy_isolated": True,
            "expect_tts_speech_ready": True,
            "expect_has_zh_cn_tts": True,
            "expect_has_en_us_tts": True,
            "min_tts_voice_count": 3,
        }
    )
    out_ok = asyncio.run(
        execute_read_windows_speech_and_dictation_posture(
            spec_ok,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_speech_fn=lambda: fake_raw,
        )
    )
    assert out_ok.ok is True
    assert out_ok.status == "ok"
    assert not hasattr(out_ok, "__dict__")
    pub = out_ok.to_public_dict()
    assert pub["total_tts_voice_count"] == 5
    assert pub["offline_speech_privacy_isolated"] is True
    assert pub["tts_speech_ready"] is True

    # Assertion failure: min_tts_voice_count not met
    spec_bad_cnt = parse_read_windows_speech_and_dictation_posture_spec(
        {"kind": "read_windows_speech_and_dictation_posture", "min_tts_voice_count": 10}
    )
    out_bad_cnt = asyncio.run(
        execute_read_windows_speech_and_dictation_posture(
            spec_bad_cnt,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_speech_fn=lambda: fake_raw,
        )
    )
    assert out_bad_cnt.ok is False
    assert out_bad_cnt.status == "assertion_failed"
    assert out_bad_cnt.error_code == "tts_voice_count_below_min"

    # Assertion failure: expect_offline_speech_privacy_isolated mismatch
    spec_bad_off = parse_read_windows_speech_and_dictation_posture_spec(
        {"kind": "read_windows_speech_and_dictation_posture", "expect_offline_speech_privacy_isolated": False}
    )
    out_bad_off = asyncio.run(
        execute_read_windows_speech_and_dictation_posture(
            spec_bad_off,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_speech_fn=lambda: fake_raw,
        )
    )
    assert out_bad_off.ok is False
    assert out_bad_off.error_code == "offline_speech_privacy_mismatch"

    # EMERGENCY_STOP hard block
    out_es = asyncio.run(
        execute_read_windows_speech_and_dictation_posture(
            spec_ok,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_speech_fn=lambda: fake_raw,
        )
    )
    assert out_es.ok is False
    assert out_es.status == "blocked_by_emergency_stop"
    assert out_es.blocked_by_emergency_stop is True

    # Tier-3 KeePass privacy redaction
    fg_kp = ForegroundWindowInfo(hwnd=99, pid=999, process_name="KeePass.exe", window_title="KeePass - Vault")
    out_t3 = asyncio.run(
        execute_read_windows_speech_and_dictation_posture(
            spec_ok,
            ipc=_FakeIpc(fg_kp),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_speech_fn=lambda: fake_raw,
        )
    )
    assert out_t3.ok is False
    assert out_t3.status == "denied"
    assert out_t3.redacted is True

    # Unavailable fallback
    out_un = asyncio.run(
        execute_read_windows_speech_and_dictation_posture(
            spec_ok,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_speech_fn=lambda: None,
        )
    )
    assert out_un.ok is False
    assert out_un.status == "unavailable"
    assert out_un.error_code == "speech_dictation_posture_unavailable"


def test_execute_read_speech_dictation_posture_live_win32_zero_pii() -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only native winreg Speech/TTS probe")
    from veripane_core_py.uia import read_win32_windows_speech_and_dictation_posture

    raw = read_win32_windows_speech_and_dictation_posture()
    assert isinstance(raw, dict)
    assert isinstance(raw["online_speech_recognition_enabled"], bool)
    assert isinstance(raw["offline_speech_privacy_isolated"], bool)
    assert raw["audio_ducking_mode"] in ("mute_others", "reduce_80pct", "reduce_50pct", "do_nothing", "default")
    assert isinstance(raw["sapi_tts_voice_count"], int) and raw["sapi_tts_voice_count"] >= 0
    assert isinstance(raw["onecore_tts_voice_count"], int) and raw["onecore_tts_voice_count"] >= 0
    assert raw["total_tts_voice_count"] == raw["sapi_tts_voice_count"] + raw["onecore_tts_voice_count"]
    assert isinstance(raw["tts_speech_ready"], bool)

    serialized = json.dumps(raw).lower()
    for forbidden in ("c:\\", "tokens\\", "mstts", "huihui", "david", "zira", "utterance", "username", "password"):
        assert forbidden not in serialized


def test_mcp_and_linter_and_trace_wire_read_speech_dictation_posture(tmp_path) -> None:
    assert "read_windows_speech_and_dictation_posture" in _MCP_SEMANTIC_PARSERS
    assert "read_windows_speech_and_dictation_posture" in _SEMANTIC_PARSERS
    assert len(_MCP_SEMANTIC_PARSERS) >= 89
    assert len(_SEMANTIC_PARSERS) >= 89
    assert ReadWindowsSpeechAndDictationPostureSpec in _READ_ONLY_SPEC_TYPE_SET
    assert ReadWindowsSpeechAndDictationPostureSpec in _SELF_GROUNDING_SPEC_TYPE_SET
    assert ReadWindowsSpeechAndDictationPostureSpec in _UNIFORM_READ_DISPATCH
    assert len(_UNIFORM_READ_DISPATCH) >= 59
    assert len(_UNIFORM_CONTROL_DISPATCH) >= 11
    assert "speech_dictation_posture_result" in _STEP_DURATION_KEY_SET

    lint = validate_playbook_payload(
        {
            "name": "speech-posture-check",
            "actions": [
                {
                    "kind": "read_windows_speech_and_dictation_posture",
                    "expect_offline_speech_privacy_isolated": True,
                    "expect_tts_speech_ready": True,
                }
            ],
        }
    )
    assert lint["ok"] is True
    assert lint["errors"] == []

    if sys.platform == "win32":
        cfg = BrainConfig()
        cfg.ipc.port = 0
        cfg.safety.strict_mode = False
        rt = VeriPanePluginRuntime(
            config=cfg,
            embedded_core=True,
            core_live=False,
            enable_hooks=False,
            enable_overlay=False,
            enable_hud=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
        )

        async def _run_rt() -> None:
            try:
                res = await rt.tool_desktop_perform_actions(
                    actions=[{"kind": "read_windows_speech_and_dictation_posture"}],
                    verify_after=False,
                )
                assert res["ok"] is True
                step_res = (res.get("results") or [{}])[0].get("speech_dictation_posture_result") or {}
                assert step_res.get("ok") is True
                assert step_res.get("status") == "ok"
            finally:
                await rt.shutdown()

        asyncio.run(_run_rt())


def test_parse_expectation_singleton_and_validation_and_uniform_control_dispatch_contracts() -> None:
    # Singleton fast-exits
    assert parse_expectation(None) is _DEFAULT_EXPECTATION
    assert parse_expectation({}) is _DEFAULT_EXPECTATION
    assert not hasattr(_DEFAULT_EXPECTATION, "__dict__")

    # Full dict C-slot construct + validation
    ae = parse_expectation(
        {
            "keep_process": "mspaint.exe",
            "max_click_change_ratio": 0.35,
            "max_white_canvas_loss_ratio": 0.4,
            "max_dominant_fill_ratio": 0.6,
            "min_drag_change_ratio": 0.001,
            "max_drag_change_ratio": 0.5,
            "allow_window_switch": True,
            "allow_same_process_window_switch": True,
            "require_visual_evidence": False,
            "prevent_flood_leak": True,
        }
    )
    assert isinstance(ae, ActionExpectation)
    assert not hasattr(ae, "__dict__")
    assert ae.keep_process == "mspaint.exe"
    assert ae.max_click_change_ratio == 0.35
    assert ae.prevent_flood_leak is True

    with pytest.raises(ValueError, match="Unknown field"):
        parse_expectation({"unknown_flag": True})
    with pytest.raises(ValueError, match="JSON object"):
        parse_expectation("not-a-dict")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="must be in"):
        parse_expectation({"max_click_change_ratio": 1.5})

    vr = VerificationReport(ok=True, status="passed", reason="ok", metrics={"delta": 0.01})
    assert not hasattr(vr, "__dict__")
    with pytest.raises(dataclasses.FrozenInstanceError):
        vr.ok = False  # type: ignore[misc]

    # Every entry in O(1) _UNIFORM_CONTROL_DISPATCH must map a slotted Spec to a coroutine executor + trace key
    for spec_cls, (exec_fn, res_key, kind_name, needs_ocr, has_danger, clear_uia) in _UNIFORM_CONTROL_DISPATCH.items():
        assert "__slots__" in spec_cls.__dict__, f"{spec_cls.__name__} missing __slots__"
        assert inspect.iscoroutinefunction(exec_fn), f"{exec_fn} must be async"
        assert res_key in _STEP_DURATION_KEY_SET, f"{res_key} missing from trace_report._STEP_DURATION_KEY_SET"
        assert isinstance(kind_name, str) and kind_name
        assert isinstance(needs_ocr, bool)
        assert isinstance(has_danger, bool)
        assert isinstance(clear_uia, bool)
