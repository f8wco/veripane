from __future__ import annotations

import os
import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from veripane_brain.secrets import load_local_secrets


ProviderName = Literal[
    "openai",
    "deepseek",
    "gemini",
    "qwen-vl",
    "ui-tars",
    "ollama",
    "lmstudio",
    "vllm",
    "openrouter",
    "custom",
]

AgentMode = Literal["control", "guide"]


class IpcConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = 18765
    token: str = "veripane-local-dev-token"
    request_timeout_sec: float = 10.0

    @property
    def ws_url(self) -> str:
        return f"ws://{self.host}:{self.port}/ws?token={self.token}"


class ModelConfig(BaseModel):
    provider: ProviderName = "openai"
    model: str = "gpt-4o"
    api_key: str = ""
    base_url: str = ""
    temperature: float = 0.1
    max_tokens: int = 1024
    timeout_sec: float = 30.0

    def resolved_api_key(self) -> str:
        if self.api_key:
            return self.api_key
        load_local_secrets()
        env_map = {
            "openai": ["OPENAI_API_KEY", "VERIPANE_API_KEY"],
            "deepseek": ["DEEPSEEK_API_KEY", "VERIPANE_API_KEY"],
            "gemini": ["GEMINI_API_KEY", "GOOGLE_API_KEY", "VERIPANE_API_KEY"],
            "qwen-vl": ["DASHSCOPE_API_KEY", "QWEN_API_KEY", "VERIPANE_API_KEY"],
            "ui-tars": ["UITARS_API_KEY", "OPENAI_API_KEY", "VERIPANE_API_KEY"],
            "ollama": ["OLLAMA_API_KEY"],
            "lmstudio": ["LMSTUDIO_API_KEY", "OPENAI_API_KEY"],
            "vllm": ["VLLM_API_KEY", "OPENAI_API_KEY"],
            "openrouter": ["OPENROUTER_API_KEY", "VERIPANE_API_KEY"],
            "custom": ["VERIPANE_API_KEY", "OPENAI_API_KEY"],
        }
        for key_name in env_map.get(self.provider, ["VERIPANE_API_KEY"]):
            val = os.getenv(key_name, "").strip()
            if val:
                return val
        if self.provider in ("ollama", "ui-tars", "lmstudio", "vllm"):
            return "local-no-key"
        return ""

    def resolved_base_url(self) -> str:
        if self.base_url:
            return self.base_url.rstrip("/")
        ollama_host = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434").strip().rstrip("/")
        defaults = {
            "openai": "https://api.openai.com/v1",
            "deepseek": "https://api.deepseek.com/v1",
            "gemini": "https://generativelanguage.googleapis.com/v1beta",
            "qwen-vl": "https://dashscope.aliyuncs.com/compatible-mode/v1",
            "ui-tars": "http://127.0.0.1:8000/v1",
            "ollama": ollama_host,
            "lmstudio": "http://127.0.0.1:1234/v1",
            "vllm": "http://127.0.0.1:8000/v1",
            "openrouter": "https://openrouter.ai/api/v1",
            "custom": "http://127.0.0.1:8000/v1",
        }
        return defaults[self.provider]


class AgentConfig(BaseModel):
    mode: AgentMode = "control"
    dry_run: bool = True
    max_steps: int = 25
    enable_uia_snapping: bool = True
    enable_crop_refinement: bool = True
    enable_post_action_verification: bool = True
    low_confidence_threshold: float = 0.72
    crop_radius_norm: int = 160
    step_cooldown_ms: int = 250


class SafetyConfig(BaseModel):
    # Default authorization mode is One-Time Authorization (`strict_mode = False`).
    # Set `strict_mode = True` (or pass `--strict-auth`) to revert to legacy 4-tier per-app confirmation.
    strict_mode: bool = False
    one_time_default_scope: Literal["all", "allowlist", "read_only"] = "all"
    one_time_default_duration: Literal["session", "24h"] = "session"
    one_time_idle_timeout_sec: int = 7200  # 2h idle auto-expiry for session grants (0 = no idle cap)
    auto_prompt_one_time_auth: bool = False  # Enabled automatically by `veripane mcp --live`
    prompt_local_danger_confirmation: bool = True  # Pop local-only modal on the 5 real danger classes
    # Local desktop user approval required before granting authorization (never self-approved remotely!)
    require_local_session_approval: bool = True
    session_approval_timeout_sec: int = 45
    confirmation_countdown_ms: int = 4000
    auto_approve_high_risk: bool = False
    enable_prompt_injection_shield: bool = True
    extra_blacklisted_processes: list[str] = Field(default_factory=list)
    extra_blacklisted_titles: list[str] = Field(default_factory=list)


class BrainConfig(BaseModel):
    ipc: IpcConfig = Field(default_factory=IpcConfig)
    model: ModelConfig = Field(default_factory=ModelConfig)
    agent: AgentConfig = Field(default_factory=AgentConfig)
    safety: SafetyConfig = Field(default_factory=SafetyConfig)

    @classmethod
    def load(cls, path: str | Path | None = None) -> "BrainConfig":
        load_local_secrets()
        data: dict = {}
        if path is not None:
            cfg_path = Path(path)
            if cfg_path.exists():
                with cfg_path.open("rb") as f:
                    data = tomllib.load(f)
        cfg = cls.model_validate(data)
        env_token = os.getenv("VERIPANE_IPC_TOKEN", "").strip()
        if env_token:
            cfg.ipc.token = env_token
        return cfg
