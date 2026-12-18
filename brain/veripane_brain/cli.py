from __future__ import annotations

import argparse
import asyncio
import logging
import sys

from veripane_brain.config import BrainConfig
from veripane_brain.gatekeeper import GateDecision
from veripane_brain.ipc_client import CoreIpcClient
from veripane_brain.models.factory import create_model_adapter
from veripane_brain.pipeline import VeriPanePipeline


async def _interactive_confirm(decision: GateDecision) -> bool:
    print(f"\n[SAFETY GATEKEEPER] {decision.reason}")
    print("Type 'yes' to allow this single action, or press Enter to cancel: ", end="", flush=True)
    loop = asyncio.get_running_loop()
    try:
        answer = await loop.run_in_executor(None, sys.stdin.readline)
    except Exception:
        return False
    return answer.strip().lower() in ("y", "yes")


async def _run_goal(args: argparse.Namespace) -> int:
    cfg = BrainConfig.load(args.config)
    if args.provider:
        cfg.model.provider = args.provider
    if args.model:
        cfg.model.model = args.model
    if args.base_url:
        cfg.model.base_url = args.base_url
    if args.mode:
        cfg.agent.mode = args.mode
    if args.live:
        cfg.agent.dry_run = False
    if args.port:
        cfg.ipc.port = args.port
    if args.token:
        cfg.ipc.token = args.token

    ipc = CoreIpcClient(cfg.ipc)
    adapter = create_model_adapter(cfg.model)
    try:
        hello = await ipc.connect()
        print(
            f"Connected to veripane-core | backend={hello.capture_backend} | "
            f"monitor={hello.monitor.width}x{hello.monitor.height} "
            f"({hello.monitor.dpi_x * 100 // 96}% DPI) | "
            f"core_dry_run={hello.dry_run} | mode={cfg.agent.mode}"
        )
        confirm_cb = _interactive_confirm if args.interactive_confirm else None
        pipeline = VeriPanePipeline(
            config=cfg,
            ipc=ipc,
            model=adapter,
            confirm_callback=confirm_cb,
        )
        result = await pipeline.run(args.goal)
        print(
            f"\nResult: completed={result.completed} "
            f"emergency_stop={result.stopped_by_emergency} "
            f"safety_blocked={result.blocked_by_safety} "
            f"steps={len(result.steps)}"
        )
        print(f"Summary: {result.summary}")
        return 0 if result.completed else 1
    finally:
        await adapter.aclose()
        await ipc.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="veripane-brain",
        description="Multimodal agent brain connecting to veripane-core over local WebSocket IPC.",
    )
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run a desktop goal against a running veripane-core engine")
    run_p.add_argument("--goal", required=True, help="Natural language task for the desktop agent")
    run_p.add_argument("--config", default=None, help="Path to TOML config file")
    run_p.add_argument(
        "--provider",
        choices=["openai", "gemini", "qwen-vl", "ui-tars", "ollama", "openrouter", "custom"],
        default=None,
    )
    run_p.add_argument("--model", default=None, help="Model name override")
    run_p.add_argument("--base-url", default=None, help="API base URL override")
    run_p.add_argument("--mode", choices=["control", "guide"], default=None)
    run_p.add_argument("--live", action="store_true", help="Disable brain-side dry-run guard")
    run_p.add_argument("--port", type=int, default=None, help="veripane-core WebSocket port")
    run_p.add_argument("--token", default=None, help="IPC auth token")
    run_p.add_argument(
        "--interactive-confirm",
        action="store_true",
        help="Prompt in terminal during Overlay countdown for high-risk actions",
    )

    chk_p = sub.add_parser("check-config", help="Validate config and display resolved provider settings")
    chk_p.add_argument("--config", default=None, help="Path to TOML config file")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if args.command == "check-config":
        cfg = BrainConfig.load(args.config)
        print(f"IPC URL:      ws://{cfg.ipc.host}:{cfg.ipc.port}/ws")
        print(f"Provider:     {cfg.model.provider}")
        print(f"Model:        {cfg.model.model}")
        print(f"Base URL:     {cfg.model.resolved_base_url()}")
        print(f"API Key Set:  {bool(cfg.model.resolved_api_key())}")
        print(f"Mode:         {cfg.agent.mode} (dry_run={cfg.agent.dry_run})")
        return 0

    if args.command == "run":
        return asyncio.run(_run_goal(args))

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
