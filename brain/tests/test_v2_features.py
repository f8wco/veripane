"""Unit & integration tests for VeriPane v2 capabilities:
  - Pre-action Paint flood-fill leak simulator (`predict_flood_fill_coverage`) + safe interior discovery
  - Quoted UIA control label handling in `is_readonly_intent`
  - Universal BYOM layer (`OllamaNativeAdapter` `/api/chat` & `/api/tags`, DeepSeek preset, `.secrets/env`)
  - One-click MCP config generator (Claude Code, Codex, Cursor, Antigravity) & SKILL.md presence
  - SAC-safe pure-Python GIF89a encoder
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import httpx
import numpy as np

from veripane_brain.config import BrainConfig, ModelConfig
from veripane_brain.image_codec import draw_filled_rect, draw_thick_line, encode_png_rgb
from veripane_brain.models.factory import create_model_adapter
from veripane_brain.models.ollama import OllamaNativeAdapter
from veripane_brain.models.openai_compat import OpenAICompatibleAdapter
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.secrets import inspect_secret_readiness, load_local_secrets
from veripane_brain.setup_cli import generate_mcp_configs
from veripane_brain.verifier import predict_flood_fill_coverage
from veripane_brain.vision_brain import is_readonly_intent


def _make_canvas_with_optional_box(closed_box: bool) -> str:
    img = np.full((480, 640, 3), (36, 40, 48), dtype=np.uint8)
    draw_filled_rect(img, 80, 120, 560, 420, (255, 255, 255))
    if closed_box:
        # Draw a solid closed rectangle in center of canvas
        draw_thick_line(img, 240, 200, 400, 200, (0, 0, 0), width=5)
        draw_thick_line(img, 400, 200, 400, 340, (0, 0, 0), width=5)
        draw_thick_line(img, 400, 340, 240, 340, (0, 0, 0), width=5)
        draw_thick_line(img, 240, 340, 240, 200, (0, 0, 0), width=5)
    return base64.b64encode(encode_png_rgb(img)).decode("ascii")


def test_predict_flood_fill_detects_blank_leak_enclosed_interior_and_safe_seed():
    blank_b64 = _make_canvas_with_optional_box(closed_box=False)
    sim_blank = predict_flood_fill_coverage(blank_b64, (500, 560))
    assert sim_blank["valid"] is True
    assert sim_blank["is_enclosed"] is False
    assert sim_blank["touches_canvas_border"] is True
    assert sim_blank["predicted_fill_ratio"] > 0.90

    boxed_b64 = _make_canvas_with_optional_box(closed_box=True)
    # Clicking INSIDE the closed box -> enclosed!
    sim_inside = predict_flood_fill_coverage(boxed_b64, (500, 560))
    assert sim_inside["valid"] is True
    assert sim_inside["is_enclosed"] is True
    assert sim_inside["touches_canvas_border"] is False
    assert 0.05 < sim_inside["predicted_fill_ratio"] < 0.30

    # Clicking OUTSIDE the closed box -> predicts leak AND discovers the safe interior pocket!
    sim_outside = predict_flood_fill_coverage(boxed_b64, (200, 350))
    assert sim_outside["valid"] is True
    assert sim_outside["is_enclosed"] is False
    assert sim_outside["safe_interior_seed_norm"] is not None
    sx, sy = sim_outside["safe_interior_seed_norm"]
    assert 380 <= sx <= 620 and 420 <= sy <= 710


def test_readonly_intent_masks_quoted_uia_control_labels():
    assert is_readonly_intent("勾选「高级查看(V)」") is False
    assert is_readonly_intent("点击「查看详情」按钮") is False
    assert is_readonly_intent("打开画图查看当前画布的像素尺寸，不保存") is True
    assert is_readonly_intent("文件资源管理器读取当前文件夹项目数量，不修改文件") is True


async def test_ollama_native_adapter_and_deepseek_provider_routing():
    captured_requests: list[dict] = []

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen2.5vl:7b"}, {"name": "llava:latest"}]})
        if request.url.path == "/api/chat":
            body = json.loads(request.content.decode("utf-8"))
            captured_requests.append(body)
            return httpx.Response(
                200,
                json={
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(
                            {
                                "thought": "Click OK button",
                                "confidence": 0.91,
                                "done": False,
                                "actions": [{"kind": "click", "x": 500, "y": 500}],
                            }
                        ),
                    }
                },
            )
        return httpx.Response(404)

    cfg_ollama = ModelConfig(provider="ollama", model="qwen2.5vl:7b", base_url="http://127.0.0.1:11434")
    adapter = create_model_adapter(cfg_ollama)
    assert isinstance(adapter, OllamaNativeAdapter)

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(_mock_handler))
    ollama = OllamaNativeAdapter(cfg_ollama, client=mock_client)
    models = await ollama.list_local_models()
    assert "qwen2.5vl:7b" in models

    step = await ollama.plan_step(
        goal="Click OK",
        mode="control",
        image_base64="QUFB",
        mime_type="image/jpeg",
        foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="notepad.exe", window_title="Notepad"),
        uia_elements=[],
        history=[],
    )
    assert len(step.actions) == 1
    assert captured_requests[0]["model"] == "qwen2.5vl:7b"
    assert captured_requests[0]["messages"][1]["images"] == ["QUFB"]
    await mock_client.aclose()

    # DeepSeek preset routes through OpenAICompatibleAdapter with correct default base URL
    cfg_ds = ModelConfig(provider="deepseek", model="deepseek-chat")
    assert cfg_ds.resolved_base_url() == "https://api.deepseek.com/v1"
    assert isinstance(create_model_adapter(cfg_ds), OpenAICompatibleAdapter)


def test_local_secrets_loader_never_overwrites_env_and_redacts(tmp_path: Path, monkeypatch):
    sec_dir = tmp_path / ".secrets"
    sec_dir.mkdir()
    (sec_dir / "env").write_text(
        "# comment\nDEEPSEEK_API_KEY=dummy-deepseek-key-001\nOPENAI_API_KEY='dummy-file-key-002'\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "dummy-process-env-003")

    loaded = load_local_secrets(repo_root=tmp_path)
    assert "DEEPSEEK_API_KEY" in loaded
    assert os.environ["DEEPSEEK_API_KEY"] == "dummy-deepseek-key-001"
    # Existing process env MUST win over file!
    assert os.environ["OPENAI_API_KEY"] == "dummy-process-env-003"

    readiness = inspect_secret_readiness(repo_root=tmp_path)
    serialized = json.dumps(readiness)
    assert "dummy-deepseek-key-001" not in serialized
    assert "dummy-process-env-003" not in serialized
    assert readiness["any_cloud_key_configured"] is True


def test_one_click_mcp_setup_configs_and_skill_file():
    stdio_cfgs = generate_mcp_configs(transport="stdio", live=True)
    for host in ("claude_code", "codex", "cursor", "antigravity"):
        assert host in stdio_cfgs
    assert "[mcp_servers.veripane]" in stdio_cfgs["codex"]["snippet_toml"]
    assert "claude mcp add" in stdio_cfgs["claude_code"]["cli"]

    http_cfgs = generate_mcp_configs(transport="streamable-http", live=True, http_port=18766)
    assert http_cfgs["endpoint"] == "http://127.0.0.1:18766/mcp"
    assert "0.0.0.0" not in json.dumps(http_cfgs)

    root = Path(__file__).resolve().parents[2]
    skill_md = root / "skills" / "veripane-computer-use" / "SKILL.md"
    assert skill_md.is_file()
    assert "veripane-computer-use" in skill_md.read_text(encoding="utf-8")


def test_sac_safe_gif_encoder_writes_valid_gif89a(tmp_path: Path):
    import sys

    root = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(root / "scripts"))
    from record_demo_gif import write_animated_gif

    f1 = np.full((60, 80, 3), (20, 40, 80), dtype=np.uint8)
    f2 = np.full((60, 80, 3), (220, 40, 40), dtype=np.uint8)
    out = tmp_path / "test.gif"
    n = write_animated_gif([f1, f2], out, delay_cs=15)
    raw = out.read_bytes()
    assert n == len(raw) and n > 200
    assert raw[:6] == b"GIF89a"
    assert raw[-1:] == b"\x3B"
