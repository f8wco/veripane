from __future__ import annotations

from typing import Any, Literal

import httpx

from veripane_brain.config import ModelConfig
from veripane_brain.models.base import CropRefinement, PlannedStep, VisionModelAdapter
from veripane_brain.models.prompts import (
    build_crop_refinement_prompt,
    build_system_prompt,
    build_user_context,
    parse_crop_refinement,
    parse_planned_step,
)
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo


class OpenAICompatibleAdapter(VisionModelAdapter):
    """Unified OpenAI-compatible multimodal adapter.

    Works out-of-the-box with:
      - OpenAI (GPT-4o / GPT-5 / o4)
      - Qwen-VL (Alibaba DashScope compatible-mode)
      - UI-TARS (local vLLM / SGLang server)
      - Ollama (`/v1/chat/completions`)
      - OpenRouter / LM Studio / custom gateways
    """

    def __init__(self, config: ModelConfig, client: httpx.AsyncClient | None = None) -> None:
        self.config = config
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(timeout=config.timeout_sec)

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        api_key = self.config.resolved_api_key()
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        return headers

    def _endpoint(self) -> str:
        base = self.config.resolved_base_url()
        if base.endswith("/chat/completions"):
            return base
        return f"{base}/chat/completions"

    async def _post_chat(self, messages: list[dict[str, Any]], json_mode: bool = True) -> str:
        body: dict[str, Any] = {
            "model": self.config.model,
            "messages": messages,
            "temperature": self.config.temperature,
            "max_tokens": self.config.max_tokens,
        }
        # Only pass response_format for providers known to support json_object reliably
        if json_mode and self.config.provider in ("openai", "qwen-vl", "openrouter"):
            body["response_format"] = {"type": "json_object"}

        resp = await self._client.post(self._endpoint(), headers=self._headers(), json=body)
        resp.raise_for_status()
        payload = resp.json()
        choices = payload.get("choices") or []
        if not choices:
            raise RuntimeError(f"Model returned empty choices: {payload}")
        content = choices[0].get("message", {}).get("content", "")
        if isinstance(content, list):
            return "".join(part.get("text", "") for part in content if isinstance(part, dict))
        return str(content)

    async def plan_step(
        self,
        *,
        goal: str,
        mode: Literal["control", "guide"],
        image_base64: str,
        mime_type: str,
        foreground: ForegroundWindowInfo | None,
        uia_elements: list[UiaElementInfo],
        history: list[str],
    ) -> PlannedStep:
        sys_prompt = build_system_prompt(mode)
        user_text = build_user_context(
            goal=goal,
            foreground=foreground,
            uia_elements=uia_elements,
            history=history,
        )
        messages = [
            {"role": "system", "content": sys_prompt},
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": user_text},
                    {
                        "type": "image_url",
                        "image_url": {"url": f"data:{mime_type};base64,{image_base64}"},
                    },
                ],
            },
        ]
        # UI-TARS fine-tuned models often prefer free-form Thought/Action output over strict json_object
        use_json_mode = self.config.provider != "ui-tars"
        raw = await self._post_chat(messages, json_mode=use_json_mode)
        return parse_planned_step(raw)

    async def refine_on_crop(
        self,
        *,
        goal: str,
        target_description: str,
        crop_image_base64: str,
        mime_type: str,
    ) -> CropRefinement:
        prompt = build_crop_refinement_prompt(goal, target_description)
        messages = [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": prompt},
                    {
                        "type": "image_url",
                        "image_url": {"url": f"data:{mime_type};base64,{crop_image_base64}"},
                    },
                ],
            }
        ]
        raw = await self._post_chat(messages, json_mode=True)
        return parse_crop_refinement(raw)
