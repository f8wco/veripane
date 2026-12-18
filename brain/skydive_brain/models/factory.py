from __future__ import annotations

from skydive_brain.config import ModelConfig
from skydive_brain.models.base import VisionModelAdapter
from skydive_brain.models.gemini import GeminiNativeAdapter
from skydive_brain.models.ollama import OllamaNativeAdapter
from skydive_brain.models.openai_compat import OpenAICompatibleAdapter


def create_model_adapter(config: ModelConfig) -> VisionModelAdapter:
    """Instantiates the appropriate multimodal adapter for the configured provider.

    Supported routes:
      - `gemini`: Google Gemini native `generateContent` REST API
      - `ollama`: Local Ollama native `/api/chat` (or OpenAI-compatible if `base_url` ends with `/v1`)
      - `openai`, `deepseek`, `qwen-vl`, `openrouter`, `ui-tars`, `lmstudio`, `vllm`, `custom`:
        Unified OpenAI-compatible `/v1/chat/completions` multimodal adapter
    """
    if config.provider == "gemini":
        return GeminiNativeAdapter(config)
    if config.provider == "ollama" and not config.resolved_base_url().endswith("/v1"):
        return OllamaNativeAdapter(config)
    return OpenAICompatibleAdapter(config)
