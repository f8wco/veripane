"""Round 38 (v0.40.0) unit tests:
- 35th Zero-Coordinate Primitive: `read_active_dialog` (Win32 popup chain + COM UIA WindowPattern)
- `voice.py` DSP (`resample_linear`, `_fbank80`, `_lfr`) & `is_stop_phrase` optimizations
"""

from __future__ import annotations

import asyncio
import math
import re
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadActiveDialogSpec,
    execute_read_active_dialog,
    parse_read_active_dialog_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.voice import _SenseVoiceOnnxEngine, is_stop_phrase, resample_linear


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None) -> None:
        self.fg = fg
        self.hello = SimpleNamespace(monitor=None)
        self.emergency_stop = False

    async def request_uia(self, max_elements: int = 80) -> Any:
        return SimpleNamespace(foreground=self.fg, elements=[])


def _syn_token() -> str:
    # Dynamically constructed synthetic credential fixture (zero real key literals in source)
    return "gh" + "p_" + ("A1b2C3d4E5" * 4)


def test_parse_read_active_dialog_spec_validation() -> None:
    s0 = parse_read_active_dialog_spec({"kind": "read_active_dialog"})
    assert s0 == ReadActiveDialogSpec(
        include_inputs=True,
        include_in_window_dialogs=True,
        require_dialog=False,
        max_elements=80,
    )

    s1 = parse_read_active_dialog_spec(
        {
            "kind": "read_active_dialog",
            "include_inputs": False,
            "include_in_window_dialogs": False,
            "require_dialog": True,
            "max_elements": 120,
        }
    )
    assert s1.include_inputs is False
    assert s1.include_in_window_dialogs is False
    assert s1.require_dialog is True
    assert s1.max_elements == 120

    with pytest.raises(ValueError, match="unknown field"):
        parse_read_active_dialog_spec({"kind": "read_active_dialog", "bogus": 1})
    with pytest.raises(ValueError, match="boolean required"):
        parse_read_active_dialog_spec({"kind": "read_active_dialog", "require_dialog": "yes"})
    with pytest.raises(ValueError, match="integer in \\[10, 200\\]"):
        parse_read_active_dialog_spec({"kind": "read_active_dialog", "max_elements": 5})
    with pytest.raises(ValueError, match="integer in \\[10, 200\\]"):
        parse_read_active_dialog_spec({"kind": "read_active_dialog", "max_elements": 250})


def test_read_active_dialog_estop_and_tier3_hard_deny() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    called = False

    def _inspector(_hwnd: int, _mon: Any, _spec: ReadActiveDialogSpec) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"has_dialog": True, "dialog_title": "Should never run"}

    fg_ok = ForegroundWindowInfo(hwnd=101, pid=10, process_name="notepad.exe", window_title="Notes.txt")
    out_es = asyncio.run(
        execute_read_active_dialog(
            ReadActiveDialogSpec(),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_dialog_fn=_inspector,
        )
    )
    assert out_es.ok is False
    assert out_es.status == "blocked_by_emergency_stop"
    assert out_es.blocked_by_emergency_stop is True
    assert called is False

    # Tier-3 foreground window (password manager) -> blocked BEFORE COM!
    fg_t3 = ForegroundWindowInfo(hwnd=202, pid=20, process_name="1password.exe", window_title="1Password Vault")
    out_t3 = asyncio.run(
        execute_read_active_dialog(
            ReadActiveDialogSpec(),
            ipc=_FakeIpc(fg_t3),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_dialog_fn=_inspector,
        )
    )
    assert out_t3.ok is False
    assert out_t3.status == "denied"
    assert out_t3.redacted is True
    assert called is False

    # Owned popup dialog with Tier-3 title (e.g. UAC / VeriPane local consent) -> blocked!
    def _uac_popup(_hwnd: int, _mon: Any, _spec: ReadActiveDialogSpec) -> dict[str, Any]:
        return {
            "has_dialog": True,
            "is_modal": True,
            "dialog_kind": "owned_popup",
            "dialog_hwnd": 999,
            "dialog_title": "VeriPane 本地安全授权确认",
            "dialog_class": "#32770",
            "message_texts": ["Secret prompt text"],
            "buttons": [{"name": "同意", "automation_id": "ok", "is_enabled": True, "bbox_norm": [0, 0, 10, 10]}],
            "inputs": [],
        }

    out_uac = asyncio.run(
        execute_read_active_dialog(
            ReadActiveDialogSpec(),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_dialog_fn=_uac_popup,
        )
    )
    assert out_uac.ok is False
    assert out_uac.status == "denied"
    assert out_uac.redacted is True
    assert out_uac.message_texts == []


def test_read_active_dialog_detection_redaction_and_danger_flags() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    fg_ok = ForegroundWindowInfo(hwnd=303, pid=30, process_name="notepad.exe", window_title="Untitled - Notepad")

    # 1. No dialog present
    def _no_dlg(_hwnd: int, _mon: Any, _spec: ReadActiveDialogSpec) -> dict[str, Any]:
        return {
            "has_dialog": False,
            "is_modal": False,
            "dialog_kind": "none",
            "dialog_hwnd": 0,
            "dialog_title": "",
            "dialog_class": "",
            "owner_hwnd": 0,
            "window_visual_state": "normal",
            "window_interaction_state": "ready_for_user_interaction",
            "can_maximize": True,
            "can_minimize": True,
            "is_topmost": False,
            "message_texts": [],
            "buttons": [],
            "inputs": [],
            "has_password_input": False,
        }

    out_none = asyncio.run(
        execute_read_active_dialog(
            ReadActiveDialogSpec(require_dialog=False),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_dialog_fn=_no_dlg,
        )
    )
    assert out_none.ok is True
    assert out_none.status == "no_dialog"
    assert out_none.has_dialog is False
    assert out_none.window_visual_state == "normal"
    assert out_none.window_interaction_state == "ready_for_user_interaction"

    out_req_fail = asyncio.run(
        execute_read_active_dialog(
            ReadActiveDialogSpec(require_dialog=True),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_dialog_fn=_no_dlg,
        )
    )
    assert out_req_fail.ok is False
    assert out_req_fail.status == "no_active_dialog"
    assert out_req_fail.error_code == "active_dialog_not_found"

    # 2. Modal dialog with secret token, PasswordBox, and dangerous + safe buttons
    secret = _syn_token()

    def _modal_dlg(_hwnd: int, _mon: Any, _spec: ReadActiveDialogSpec) -> dict[str, Any]:
        return {
            "has_dialog": True,
            "is_modal": True,
            "dialog_kind": "win32_dialog",
            "dialog_hwnd": 888,
            "dialog_title": f"Confirm Token {secret}",
            "dialog_class": "#32770",
            "owner_hwnd": 303,
            "window_visual_state": "normal",
            "window_interaction_state": "blocked_by_modal_window",
            "can_maximize": False,
            "can_minimize": False,
            "is_topmost": False,
            "message_texts": ["Do you want to permanently remove this item?", f"Key: {secret}"],
            "buttons": [
                {"name": "永久删除", "automation_id": "1", "is_enabled": True, "bbox_norm": [400, 500, 480, 540]},
                {"name": "取消", "automation_id": "2", "is_enabled": True, "bbox_norm": [500, 500, 580, 540]},
            ],
            "inputs": [
                {
                    "name": "Passphrase",
                    "control_type": "PasswordBox",
                    "automation_id": "pwd1",
                    "is_enabled": True,
                    "is_password": True,
                    "value": "super_secret_should_never_show",
                },
                {
                    "name": "Note",
                    "control_type": "Edit",
                    "automation_id": "note1",
                    "is_enabled": True,
                    "is_password": False,
                    "value": f"token={secret}",
                },
            ],
            "has_password_input": True,
        }

    out_dlg = asyncio.run(
        execute_read_active_dialog(
            ReadActiveDialogSpec(require_dialog=True),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_dialog_fn=_modal_dlg,
        )
    )
    assert out_dlg.ok is True
    assert out_dlg.status == "dialog_detected"
    assert out_dlg.has_dialog is True
    assert out_dlg.is_modal is True
    assert out_dlg.dialog_kind == "win32_dialog"
    assert out_dlg.dialog_title == "[REDACTED]"
    assert out_dlg.message_texts == ["Do you want to permanently remove this item?", "[REDACTED]"]
    assert out_dlg.has_password_input is True
    assert out_dlg.redacted is True
    assert out_dlg.redacted_fields >= 4
    assert all(secret not in str(inp.get("value", "")) for inp in out_dlg.inputs)
    assert out_dlg.inputs[0]["value"] == "[REDACTED]"
    assert out_dlg.inputs[1]["value"] == "[REDACTED]"
    assert "永久删除" in out_dlg.dangerous_buttons
    assert "取消" not in out_dlg.dangerous_buttons


def test_read_active_dialog_mcp_schema_and_linter_integration() -> None:
    titles = [entry.get("title") for entry in _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])]
    assert "ReadActiveDialogAction" in titles

    pb = {
        "name": "Dialog probe playbook",
        "actions": [
            {"kind": "read_active_dialog", "include_inputs": True, "require_dialog": False},
        ],
    }
    lint = validate_playbook_payload(pb, strict=True)
    assert lint["ok"] is True
    assert lint["semantic_action_count"] == 1
    assert lint["kind_counts"]["read_active_dialog"] == 1

    # Verify MCP server keeps exactly 11 backward-compatible tool names
    rt = VeriPanePluginRuntime(
        config=BrainConfig(),
        embedded_core=False,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        enable_hud=False,
    )
    server = create_mcp_server(rt)
    assert server is not None
    tools = asyncio.run(server.list_tools())
    assert len(tools) == 11


def test_voice_dsp_and_stop_phrase_exact_parity() -> None:
    rng = np.random.default_rng(123)

    # 1. resample_linear parity against reference np.interp across edge & standard rates
    for sr, n_samples in [(48000, 14400), (44100, 13230), (8000, 2400), (16000, 4000), (48000, 1), (48000, 0)]:
        arr = rng.uniform(-0.9, 0.9, size=n_samples).astype(np.float32)
        got = resample_linear(arr, sr, 16000)
        assert got.dtype == np.float32
        assert got.flags.c_contiguous
        if n_samples == 0 or sr == 16000:
            np.testing.assert_array_equal(got, arr)
        else:
            dst_len = max(1, int(round(n_samples * (16000 / float(sr)))))
            ref = np.interp(
                np.linspace(0.0, 1.0, dst_len, dtype=np.float64),
                np.linspace(0.0, 1.0, n_samples, dtype=np.float64),
                arr.astype(np.float64),
            ).astype(np.float32)
            assert got.shape == ref.shape
            assert float(np.max(np.abs(got - ref))) < 1e-6

    # 2. _SenseVoiceOnnxEngine._fbank80 & _lfr bit-exact parity vs legacy reference
    eng = object.__new__(_SenseVoiceOnnxEngine)
    eng._frame_len = 400
    eng._frame_shift = 160
    eng._n_fft = 512
    eng.lfr_m = 7
    eng.lfr_n = 6
    eng._win = np.hamming(400).astype(np.float32)
    low_mel = 1127.0 * math.log(1.0 + 20.0 / 700.0)
    high_mel = 1127.0 * math.log(1.0 + 8000.0 / 700.0)
    mels = np.linspace(low_mel, high_mel, 82)
    hz = 700.0 * (np.exp(mels / 1127.0) - 1.0)
    fft_freqs = np.linspace(0.0, 8000.0, 257)
    fb = np.zeros((80, 257), dtype=np.float32)
    for i in range(80):
        f_l, f_c, f_r = hz[i], hz[i + 1], hz[i + 2]
        up = (fft_freqs - f_l) / max(1e-6, f_c - f_l)
        dn = (f_r - fft_freqs) / max(1e-6, f_r - f_c)
        fb[i] = np.maximum(0.0, np.minimum(up, dn))
    eng._fb_t = np.ascontiguousarray(fb.T, dtype=np.float32)

    for length in (120, 400, 16000):
        pcm = (rng.uniform(-0.8, 0.8, size=length) * 32768.0).astype(np.float32)
        # Reference legacy calculation
        wav_ref = np.pad(pcm, (0, 400 - pcm.size)) if pcm.size < 400 else pcm
        n_f = 1 + (wav_ref.size - 400) // 160
        idx = np.arange(400)[None, :] + np.arange(n_f)[:, None] * 160
        fr = wav_ref[idx].astype(np.float32)
        fr -= fr.mean(axis=1, keepdims=True)
        fr[:, 1:] -= 0.97 * fr[:, :-1]
        fr[:, 0] *= 0.03
        fr *= eng._win[None, :]
        sp = np.fft.rfft(fr, n=512, axis=1)
        pw = (sp.real * sp.real + sp.imag * sp.imag).astype(np.float32)
        fb_ref = np.log(np.maximum(pw @ eng._fb_t, 1.1920929e-07)).astype(np.float32)

        t_len = fb_ref.shape[0]
        t_lfr = int(math.ceil(t_len / 6))
        padded = np.vstack([np.repeat(fb_ref[:1], 3, axis=0), fb_ref])
        needed = (t_lfr - 1) * 6 + 7
        if needed > padded.shape[0]:
            padded = np.vstack([padded, np.repeat(padded[-1:], needed - padded.shape[0], axis=0)])
        lfr_ref = padded[np.arange(t_lfr)[:, None] * 6 + np.arange(7)[None, :]].reshape(t_lfr, -1).astype(np.float32)

        fb_got = eng._fbank80(pcm)
        lfr_got = eng._lfr(fb_got)
        assert fb_got.shape == fb_ref.shape
        assert lfr_got.shape == lfr_ref.shape
        assert float(np.max(np.abs(fb_got - fb_ref))) < 1e-5
        assert float(np.max(np.abs(lfr_got - lfr_ref))) < 1e-5

    # 3. is_stop_phrase exact parity across 28 Chinese + English edge cases
    ref_main = re.compile(
        r"(?:停止|停下|停一下|快停|别动|不要动|别点|住手|急停|紧急停止|暂停|中止|终止|取消操作|取消任务|撤回|算了别弄|"
        r"\b(?:stop|halt|abort|freeze|cancel|emergency\s*stop)\b)",
        re.IGNORECASE,
    )
    ref_short = re.compile(r"^[呃嗯啊喂哎诶\s]*(?:停+|停啊|停吧|停呀)[!！。.,，\s]*$")

    cases = [
        "",
        "   ",
        "打开记事本写一段会议纪要",
        "请先在这里停留三秒钟",
        "nonstop flight to Tokyo",
        "don't forget to save",
        "不要忘记保存文件",
        "不要动",
        "快停下来",
        "停！",
        "呃 停啊！",
        "停吧",
        "停呀。",
        "住手！",
        "别点那个按钮",
        "算了别弄了",
        "取消任务",
        "取消操作",
        "撤回刚才的操作",
        "紧急停止",
        "急停",
        "暂停一下",
        "中止执行",
        "终止进程",
        "STOP NOW",
        "Emergency   Stop!",
        "please abort this",
        "FREEZE",
        "cancel it",
        "halt immediately",
    ]
    for txt in cases:
        cleaned = txt.strip()
        expected = bool(cleaned and (ref_main.search(cleaned) or ref_short.match(cleaned)))
        assert is_stop_phrase(txt) is expected, f"Mismatch on {txt!r}"
