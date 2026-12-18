from __future__ import annotations

import argparse
import asyncio
import logging
import os

from veripane_core_py.capture import ScreenCapturer
from veripane_core_py.config import EngineConfig
from veripane_core_py.dpi import init_dpi_awareness, query_monitors, query_virtual_desktop
from veripane_core_py.ipc import CoreEngineServer
from veripane_core_py.uia import capture_uia_snapshot


def run_self_test(cfg: EngineConfig) -> int:
    dpi_aware = init_dpi_awareness()
    monitors = query_monitors()
    mon = monitors[cfg.monitor_index] if 0 <= cfg.monitor_index < len(monitors) else monitors[0]
    vdesk = query_virtual_desktop()
    print("=== veripane-core-py read-only self-test ===")
    print(f"DPI Aware v2: {dpi_aware}")
    print(
        f"Monitor {mon.index}: {mon.width}x{mon.height} at ({mon.left},{mon.top}) "
        f"DPI={mon.dpi_x}x{mon.dpi_y} ({mon.dpi_x * 100 // 96}%)"
    )
    print(f"Virtual Desktop: {vdesk.width}x{vdesk.height} at ({vdesk.left},{vdesk.top})")
    capturer = ScreenCapturer(mon, cfg.scale_width, cfg.jpeg_quality, cfg.min_dirty_ratio)
    pkt = capturer.capture_next(force=True)
    if pkt is not None:
        kb = len(pkt.image_base64) * 3 // 4 // 1024
        print(
            f"Capture OK ({pkt.backend}): {pkt.physical_width}x{pkt.physical_height} -> "
            f"{pkt.encoded_width}x{pkt.encoded_height} JPEG ({kb} KB) in {pkt.capture_latency_ms:.1f} ms"
        )
    fg, elems = capture_uia_snapshot(mon, 25)
    print(f"Foreground window: {fg}")
    print(f"Child controls sampled: {len(elems)}")
    print("=== self-test complete (0 input events injected) ===")
    return 0


async def _serve_forever(cfg: EngineConfig) -> int:
    server = CoreEngineServer(cfg)
    await server.start()
    try:
        while True:
            await asyncio.sleep(1.0)
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await server.stop()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="veripane-core-py",
        description="Pure Python ctypes Win32 native engine implementing protocol/schema.md",
    )
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=18765)
    p.add_argument("--token", default=os.getenv("VERIPANE_IPC_TOKEN", "veripane-local-dev-token"))
    p.add_argument("--live", action="store_true", help="Enable LIVE SendInput (default is DRY-RUN)")
    p.add_argument("--monitor", type=int, default=0)
    p.add_argument("--max-fps", type=int, default=10)
    p.add_argument("--scale-width", type=int, default=1280)
    p.add_argument("--jpeg-quality", type=int, default=78)
    p.add_argument("--min-dirty-ratio", type=float, default=0.002)
    p.add_argument("--mouse-override-px", type=int, default=14)
    p.add_argument("--no-hooks", action="store_true")
    p.add_argument("--no-overlay", action="store_true")
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--verbose", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    cfg = EngineConfig(
        host=args.host,
        port=args.port,
        auth_token=args.token,
        dry_run=not args.live,
        monitor_index=args.monitor,
        max_fps=args.max_fps,
        scale_width=args.scale_width,
        jpeg_quality=args.jpeg_quality,
        min_dirty_ratio=args.min_dirty_ratio,
        mouse_override_threshold_px=args.mouse_override_px,
        enable_hooks=not args.no_hooks,
        enable_overlay=not args.no_overlay,
    )
    if args.self_test:
        return run_self_test(cfg)
    try:
        return asyncio.run(_serve_forever(cfg))
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
