import json

import httpx
import pytest

from veripane_brain.config import ModelConfig
from veripane_brain.models.factory import create_model_adapter
from veripane_brain.models.gemini import GeminiNativeAdapter
from veripane_brain.models.ollama import OllamaNativeAdapter
from veripane_brain.models.openai_compat import OpenAICompatibleAdapter
from veripane_brain.models.prompts import parse_crop_refinement, parse_planned_step
from veripane_brain.protocol import (
    ClickAction,
    DragAction,
    HotkeyAction,
    ScrollAction,
    TypeTextAction,
)


def test_factory_selects_expected_adapters_and_defaults():
    for provider, expected_url_part in [
        ("openai", "api.openai.com"),
        ("deepseek", "api.deepseek.com"),
        ("qwen-vl", "dashscope.aliyuncs.com"),
        ("ui-tars", "127.0.0.1:8000"),
        ("openrouter", "openrouter.ai"),
    ]:
        cfg = ModelConfig(provider=provider, model="test-model")
        adapter = create_model_adapter(cfg)
        assert isinstance(adapter, OpenAICompatibleAdapter)
        assert expected_url_part in cfg.resolved_base_url()

    ollama_cfg = ModelConfig(provider="ollama", model="qwen2.5vl:7b")
    assert isinstance(create_model_adapter(ollama_cfg), OllamaNativeAdapter)
    assert "127.0.0.1:11434" in ollama_cfg.resolved_base_url()

    ollama_v1_cfg = ModelConfig(provider="ollama", model="qwen2.5vl:7b", base_url="http://127.0.0.1:11434/v1")
    assert isinstance(create_model_adapter(ollama_v1_cfg), OpenAICompatibleAdapter)

    gem_cfg = ModelConfig(provider="gemini", model="gemini-2.5-flash", api_key="test-key")
    gem_adapter = create_model_adapter(gem_cfg)
    assert isinstance(gem_adapter, GeminiNativeAdapter)


def test_parse_fenced_json_and_unit_float_coordinates():
    raw = """Here is the plan:
```json
{
  "thought": "Click the Save button",
  "confidence": 0.91,
  "target_text": "Save",
  "done": false,
  "actions": [{"kind": "click", "x": 0.45, "y": 0.20, "button": "left", "clicks": 1}]
}
```"""
    step = parse_planned_step(raw)
    assert step.confidence == pytest.approx(0.91)
    assert step.target_text == "Save"
    assert len(step.actions) == 1
    assert isinstance(step.actions[0], ClickAction)
    assert (step.actions[0].x, step.actions[0].y) == (450, 200)


def test_parse_uitars_native_action_syntax_variants():
    s_click = parse_planned_step(
        "Thought: Open Notepad icon\nAction: left_double(start_box='<|box_start|>(320,640)<|box_end|>')"
    )
    assert isinstance(s_click.actions[0], ClickAction)
    assert (s_click.actions[0].x, s_click.actions[0].y, s_click.actions[0].clicks) == (320, 640, 2)

    s_type = parse_planned_step("Thought: Type greeting\nAction: type(content='你好世界')")
    assert isinstance(s_type.actions[0], TypeTextAction)
    assert s_type.actions[0].text == "你好世界"

    s_hk = parse_planned_step("Thought: Save document\nAction: hotkey(key='ctrl s')")
    assert isinstance(s_hk.actions[0], HotkeyAction)
    assert s_hk.actions[0].keys == ["ctrl", "s"]

    s_drag = parse_planned_step("Thought: Drag slider\nAction: drag(start_box='(100,200)', end_box='(400,200)')")
    assert isinstance(s_drag.actions[0], DragAction)
    assert (s_drag.actions[0].from_x, s_drag.actions[0].to_x) == (100, 400)

    s_scroll = parse_planned_step("Thought: Scroll down\nAction: scroll(start_box='(500,500)', direction='down')")
    assert isinstance(s_scroll.actions[0], ScrollAction)
    assert s_scroll.actions[0].delta_y < 0

    s_done = parse_planned_step("Thought: All done!\nAction: finished(content='Completed')")
    assert s_done.done is True


def test_parse_crop_refinement_json_and_tuple_fallback():
    c1 = parse_crop_refinement('{"x": 512, "y": 488, "confidence": 0.96, "thought": "exact icon center"}')
    assert (c1.x, c1.y) == (512, 488)

    c2 = parse_crop_refinement("Target center is at (610, 390).")
    assert (c2.x, c2.y) == (610, 390)


async def test_openai_compatible_adapter_http_request_shape():
    captured_req: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured_req["url"] = str(request.url)
        captured_req["auth"] = request.headers.get("authorization")
        captured_req["body"] = json.loads(request.content.decode())
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "thought": "Click 7 on calculator",
                                    "confidence": 0.94,
                                    "target_text": "Seven",
                                    "done": False,
                                    "actions": [{"kind": "click", "x": 200, "y": 400}],
                                }
                            )
                        }
                    }
                ]
            },
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        adapter = OpenAICompatibleAdapter(
            ModelConfig(provider="qwen-vl", model="qwen3-vl-plus", api_key="sk-qwen-test"),
            client=client,
        )
        step = await adapter.plan_step(
            goal="Press 7",
            mode="control",
            image_base64="AAAA",
            mime_type="image/jpeg",
            foreground=None,
            uia_elements=[],
            history=[],
        )
    assert "dashscope.aliyuncs.com" in captured_req["url"]
    assert captured_req["auth"] == "Bearer sk-qwen-test"
    assert captured_req["body"]["model"] == "qwen3-vl-plus"
    assert step.actions[0].x == 200


async def test_gemini_native_adapter_http_request_shape():
    captured_req: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured_req["url"] = str(request.url)
        captured_req["key"] = request.headers.get("x-goog-api-key")
        captured_req["body"] = json.loads(request.content.decode())
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": json.dumps(
                                        {
                                            "thought": "Highlight File menu",
                                            "confidence": 0.95,
                                            "done": False,
                                            "annotations": [
                                                {
                                                    "kind": "circle",
                                                    "box_norm": [10, 10, 80, 40],
                                                    "label": "File",
                                                    "color": "#34C759",
                                                }
                                            ],
                                            "actions": [],
                                        }
                                    )
                                }
                            ]
                        }
                    }
                ]
            },
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        adapter = GeminiNativeAdapter(
            ModelConfig(provider="gemini", model="gemini-2.5-flash", api_key="gem-test-key"),
            client=client,
        )
        step = await adapter.plan_step(
            goal="Show me File menu",
            mode="guide",
            image_base64="BBBB",
            mime_type="image/jpeg",
            foreground=None,
            uia_elements=[],
            history=[],
        )
    assert "models/gemini-2.5-flash:generateContent" in captured_req["url"]
    assert captured_req["key"] == "gem-test-key"
    assert step.annotations[0].label == "File"
