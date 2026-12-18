use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use tokio::sync::{broadcast, mpsc};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use veripane_core::capture::{CapturedFramePacket, FrameStore, ScreenCapturer};
use veripane_core::config::EngineConfig;
use veripane_core::dpi::{init_dpi_awareness, query_monitors, query_virtual_desktop};
use veripane_core::input::InputExecutor;
use veripane_core::ipc::{run_ipc_server, EngineContext};
use veripane_core::overlay::OverlayManager;
use veripane_core::safety::SafetyController;

#[derive(Parser, Debug)]
#[command(
    name = "veripane-core",
    version,
    about = "Real-time Windows native screen-control engine (DXGI + LL Kill-Switch + SendInput + UIA + Click-Through Overlay)"
)]
struct Cli {
    /// Local bind host (keep 127.0.0.1 for security).
    #[arg(long, default_value = "127.0.0.1")]
    host: String,

    /// Local WebSocket IPC port.
    #[arg(long, default_value_t = 18765)]
    port: u16,

    /// Shared IPC authentication token (or set VERIPANE_IPC_TOKEN).
    #[arg(long, env = "VERIPANE_IPC_TOKEN", default_value = "veripane-local-dev-token")]
    token: String,

    /// Enable LIVE Win32 SendInput injection. Without this flag, runs in safe DRY-RUN mode!
    #[arg(long, default_value_t = false)]
    live: bool,

    /// Target monitor index (0 = primary).
    #[arg(long, default_value_t = 0)]
    monitor: usize,

    /// Maximum streaming FPS (static screens emit 0 FPS).
    #[arg(long, default_value_t = 10)]
    max_fps: u32,

    /// Downscaled streaming frame width (0 = native resolution).
    #[arg(long, default_value_t = 1280)]
    scale_width: u32,

    /// JPEG quality (10..=100) for regular frame stream.
    #[arg(long, default_value_t = 78)]
    jpeg_quality: u8,

    /// Minimum dirty ratio (0.0..=1.0) required to emit a new frame.
    #[arg(long, default_value_t = 0.002)]
    min_dirty_ratio: f32,

    /// Physical mouse displacement (px) triggering human-override EMERGENCY_STOP.
    #[arg(long, default_value_t = 14)]
    mouse_override_px: i32,

    /// Disable Win32 low-level hooks (testing only).
    #[arg(long, default_value_t = false)]
    no_hooks: bool,

    /// Disable click-through overlay window.
    #[arg(long, default_value_t = false)]
    no_overlay: bool,

    /// Run non-invasive read-only diagnostics (DPI, monitors, capture latency, foreground UIA) and exit.
    #[arg(long, default_value_t = false)]
    self_test: bool,
}

#[tokio::main]
async fn main() {
    // STEP 0 (MANDATORY FIRST LINE): Enable Per-Monitor DPI Aware v2 before any Win32 geometry call.
    let dpi_aware = init_dpi_awareness();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let cfg = EngineConfig {
        host: cli.host,
        port: cli.port,
        auth_token: cli.token,
        dry_run: !cli.live,
        monitor_index: cli.monitor,
        max_fps: cli.max_fps,
        scale_width: cli.scale_width,
        jpeg_quality: cli.jpeg_quality,
        min_dirty_ratio: cli.min_dirty_ratio,
        mouse_override_threshold_px: cli.mouse_override_px,
        double_esc_window_ms: 1000,
        enable_hooks: !cli.no_hooks,
        enable_overlay: !cli.no_overlay,
    };

    let monitors = query_monitors();
    let monitor = monitors
        .get(cfg.monitor_index)
        .copied()
        .unwrap_or(monitors[0]);
    let vdesk = query_virtual_desktop();

    info!(
        dpi_aware,
        monitors = monitors.len(),
        selected_monitor = ?monitor,
        virtual_desktop = ?vdesk,
        dry_run = cfg.dry_run,
        "veripane-core initialized"
    );

    if cli.self_test {
        run_self_test(monitor, &cfg);
        return;
    }

    if !cfg.dry_run {
        warn!("LIVE INPUT MODE ENABLED (--live): SendInput will control mouse/keyboard. Move mouse or double-press Esc to EMERGENCY STOP!");
    } else {
        info!("Running in safe DRY-RUN mode (pass --live inside Windows Sandbox to enable SendInput)");
    }

    // STEP 1 (Brakes first): Arm hardware kill-switch & human-override hooks BEFORE capture/input!
    let safety = SafetyController::new(cfg.mouse_override_threshold_px, cfg.double_esc_window_ms);
    if cfg.enable_hooks {
        safety.start_hooks();
    }

    // STEP 2: Start click-through overlay with WDA_EXCLUDEFROMCAPTURE before capture stream begins
    let overlay = if cfg.enable_overlay {
        OverlayManager::start(monitor)
    } else {
        OverlayManager::new_disabled()
    };

    // STEP 3: Start dedicated DXGI/GDI incremental capture thread
    let frame_store = FrameStore::new();
    let (frame_tx, _) = broadcast::channel::<CapturedFramePacket>(4);
    let (force_frame_tx, mut force_frame_rx) = mpsc::unbounded_channel::<()>();
    let (shutdown_tx, shutdown_rx) = broadcast::channel::<()>(4);

    let capture_store = frame_store.clone();
    let capture_frame_tx = frame_tx.clone();
    let capture_interval = Duration::from_millis(cfg.frame_interval_ms());
    let scale_w = cfg.scale_width;
    let jpeg_q = cfg.jpeg_quality;
    let min_dirty = cfg.min_dirty_ratio;
    let mut capture_shutdown = shutdown_tx.subscribe();

    let (backend_tx, backend_rx) = std::sync::mpsc::channel::<String>();

    std::thread::Builder::new()
        .name("veripane-capture".into())
        .spawn(move || {
            let mut capturer =
                ScreenCapturer::new(monitor, scale_w, jpeg_q, min_dirty, capture_store);
            let _ = backend_tx.send(capturer.backend_name().to_string());

            loop {
                if capture_shutdown.try_recv().is_ok() {
                    break;
                }
                let mut forced = false;
                while force_frame_rx.try_recv().is_ok() {
                    forced = true;
                }

                match capturer.capture_next(forced) {
                    Ok(Some(pkt)) => {
                        let _ = capture_frame_tx.send(pkt);
                    }
                    Ok(None) => {
                        // Static screen silence: zero encoding or IPC traffic!
                    }
                    Err(e) => {
                        warn!(error = %e, "Frame capture tick failed");
                    }
                }
                std::thread::sleep(capture_interval);
            }
        })
        .expect("failed to spawn capture thread");

    let capture_backend = backend_rx
        .recv_timeout(Duration::from_secs(3))
        .unwrap_or_else(|_| "unknown".to_string());

    let executor = Arc::new(InputExecutor::new(
        cfg.dry_run,
        monitor,
        vdesk,
        Arc::clone(&safety),
    ));

    let ctx = Arc::new(EngineContext {
        config: cfg,
        dpi_aware,
        capture_backend,
        monitor,
        virtual_desktop: vdesk,
        safety: Arc::clone(&safety),
        executor,
        overlay: Arc::clone(&overlay),
        frame_store,
        frame_tx,
        force_frame_tx,
    });

    // Spawn Ctrl+C graceful shutdown watcher
    let shutdown_tx_sig = shutdown_tx.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            info!("Ctrl+C received — shutting down veripane-core");
            let _ = shutdown_tx_sig.send(());
        }
    });

    if let Err(e) = run_ipc_server(ctx, shutdown_rx).await {
        error!(error = %e, "IPC server terminated with error");
    }

    let _ = shutdown_tx.send(());
    overlay.shutdown();
    safety.stop_hooks();
}

fn run_self_test(monitor: veripane_core::protocol::MonitorInfo, cfg: &EngineConfig) {
    println!("=== veripane-core read-only self-test ===");
    println!(
        "Monitor {}: {}x{} at ({},{}) DPI={}x{} ({}%)",
        monitor.index,
        monitor.width,
        monitor.height,
        monitor.left,
        monitor.top,
        monitor.dpi_x,
        monitor.dpi_y,
        (monitor.dpi_x * 100) / 96
    );
    let store = FrameStore::new();
    let mut capturer = ScreenCapturer::new(
        monitor,
        cfg.scale_width,
        cfg.jpeg_quality,
        cfg.min_dirty_ratio,
        store,
    );
    println!("Capture backend: {}", capturer.backend_name());
    match capturer.capture_next(true) {
        Ok(Some(pkt)) => {
            println!(
                "Capture OK: {}x{} -> {}x{} JPEG ({} KB) in {:.1} ms",
                pkt.physical_width,
                pkt.physical_height,
                pkt.encoded_width,
                pkt.encoded_height,
                pkt.image_base64.len() * 3 / 4 / 1024,
                pkt.capture_latency_ms
            );
        }
        Ok(None) => println!("Capture returned static frame"),
        Err(e) => println!("Capture error: {e}"),
    }
    let (fg, elements) = veripane_core::uia::capture_uia_snapshot(&monitor, 25);
    println!("Foreground window: {:?}", fg);
    println!("UIA interactive elements sampled: {}", elements.len());
    println!("=== self-test complete (0 input events injected) ===");
}
