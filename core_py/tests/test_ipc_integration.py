"""Real cross-package integration test: `veripane_core_py` <-> `veripane_brain` over loopback WebSocket."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest
import websockets

# Allow importing sibling `brain` package during monorepo pytest runs
BRAIN_DIR = str(Path(__file__).resolve().parents[2] / "brain")
if BRAIN_DIR not in sys.path:
    sys.path.insert(0, BRAIN_DIR)

from veripane_brain.config import BrainConfig
from veripane_brain.ipc_client import CoreIpcClient
from veripane_brain.models.base import CropRefinement, PlannedStep, VisionModelAdapter
from veripane_brain.pipeline import VeriPanePipeline
from veripane_brain.protocol import ClickAction, TypeTextAction

from veripane_core_py.config import EngineConfig
from veripane_core_py.ipc import CoreEngineServer
from veripane_core_py.protocol import ForegroundWindowInfo, UiaElementInfo


class _ScriptedAdapter(VisionModelAdapter):
    def __init__(self, steps: list[PlannedStep]) -> None:
        self._steps = list(steps)
        self.crop_calls = 0

    async def plan_step(self, **kwargs):
        if not self._steps:
            return PlannedStep(thought="done", done=True, done_summary="Completed")
        return self._steps.pop(0)

    async def refine_on_crop(self, **kwargs):
        self.crop_calls += 1
        return CropRefinement(x=500, y=500, confidence=0.95)


async def test_core_py_rejects_bad_token_and_runs_full_brain_pipeline_dry_run(monkeypatch):
    # Ensure deterministic harmless foreground context even on CI runners focused on WindowsTerminal.exe
    monkeypatch.setattr(
        "veripane_core_py.ipc.capture_uia_snapshot",
        lambda _mon, _limit: (
            ForegroundWindowInfo(hwnd=1, pid=100, process_name="notepad.exe", window_title="Untitled - Notepad"),
            [
                UiaElementInfo(
                    name="Text Editor",
                    control_type="Edit",
                    automation_id="Edit",
                    bbox_norm=(100, 150, 900, 850),
                    bbox_px=(192, 162, 1728, 918),
                    is_enabled=True,
                )
            ],
        ),
    )

    core_cfg = EngineConfig(
        host="127.0.0.1",
        port=0,
        auth_token="integration-secret",
        dry_run=True,
        enable_hooks=False,
        enable_overlay=False,
        scale_width=640,
    )
    server = CoreEngineServer(core_cfg)
    port = await server.start()

    try:
        # 1. Wrong token rejected with HTTP 401
        with pytest.raises(Exception):
            async with websockets.connect(f"ws://127.0.0.1:{port}/ws?token=wrong"):
                pass

        # 2. Full Brain <-> Core_py end-to-end pipeline in Dry-Run mode (including Stage-2 real PNG crop!)
        brain_cfg = BrainConfig()
        brain_cfg.ipc.port = port
        brain_cfg.ipc.token = "integration-secret"
        brain_cfg.agent.dry_run = True
        brain_cfg.agent.step_cooldown_ms = 20

        ipc = CoreIpcClient(brain_cfg.ipc)
        hello = await ipc.connect()
        assert hello.dry_run is True
        assert hello.dpi_aware is True

        model = _ScriptedAdapter(
            [
                PlannedStep(
                    thought="Low confidence click triggers real lossless PNG crop from core_py",
                    confidence=0.55,
                    actions=[ClickAction(x=500, y=500)],
                ),
                PlannedStep(
                    thought="Type Chinese greeting in dry-run",
                    confidence=0.95,
                    actions=[TypeTextAction(text="你好 VeriPane")],
                ),
                PlannedStep(thought="All done", confidence=0.99, done=True, done_summary="Dry-run OK"),
            ]
        )

        try:
            res = await VeriPanePipeline(config=brain_cfg, ipc=ipc, model=model).run("Dry-run test")
            assert res.completed is True
            assert model.crop_calls == 1

            # 3. Verify emergency stop command propagates immediately and blocks subsequent actions
            await ipc.trigger_emergency_stop()
            await asyncio.sleep(0.05)
            assert ipc.emergency_stop is True
            blocked = await ipc.execute_action(ClickAction(x=400, y=400))
            assert blocked.ok is False
            assert blocked.blocked_by_emergency_stop is True

            await ipc.reset_emergency_stop()
            await asyncio.sleep(0.05)
            assert ipc.emergency_stop is False
        finally:
            await ipc.close()
    finally:
        await server.stop()
