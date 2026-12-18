use std::net::SocketAddr;
use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, error, info, warn};

use crate::capture::{encode_highres_crop_png, CapturedFramePacket, FrameStore};
use crate::config::EngineConfig;
use crate::input::InputExecutor;
use crate::overlay::OverlayManager;
use crate::protocol::{
    BrainCommand, CoreEvent, MonitorInfo, SafetyReason, VirtualDesktopInfo, PROTOCOL_VERSION,
};
use crate::safety::SafetyController;
use crate::uia::capture_uia_snapshot;

/// Shared engine runtime context accessible by every WebSocket IPC connection.
pub struct EngineContext {
    pub config: EngineConfig,
    pub dpi_aware: bool,
    pub capture_backend: String,
    pub monitor: MonitorInfo,
    pub virtual_desktop: VirtualDesktopInfo,
    pub safety: Arc<SafetyController>,
    pub executor: Arc<InputExecutor>,
    pub overlay: Arc<OverlayManager>,
    pub frame_store: FrameStore,
    pub frame_tx: broadcast::Sender<CapturedFramePacket>,
    pub force_frame_tx: mpsc::UnboundedSender<()>,
}

/// Validates bearer token in either `?token=...` query string or `Authorization: Bearer ...` header.
pub fn validate_request_token(req: &Request, expected_token: &str) -> bool {
    if expected_token.is_empty() {
        return true;
    }
    if let Some(auth) = req.headers().get("authorization") {
        if let Ok(s) = auth.to_str() {
            if let Some(tok) = s.strip_prefix("Bearer ") {
                if tok.trim() == expected_token {
                    return true;
                }
            }
        }
    }
    if let Some(query) = req.uri().query() {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "token" && v == expected_token {
                    return true;
                }
            }
        }
    }
    false
}

/// Runs the loopback WebSocket IPC server until shutdown signal.
pub async fn run_ipc_server(
    ctx: Arc<EngineContext>,
    shutdown_rx: broadcast::Receiver<()>,
) -> Result<(), String> {
    let addr = ctx.config.bind_addr();
    let listener = TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("Failed to bind IPC server on {addr}: {e}"))?;
    run_ipc_on_listener(listener, ctx, shutdown_rx).await
}

/// Runs the IPC server on an already-bound `TcpListener` (useful for ephemeral-port tests).
pub async fn run_ipc_on_listener(
    listener: TcpListener,
    ctx: Arc<EngineContext>,
    mut shutdown_rx: broadcast::Receiver<()>,
) -> Result<(), String> {
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;
    info!(%local_addr, dry_run = ctx.config.dry_run, "Local WebSocket IPC server listening");

    loop {
        tokio::select! {
            _ = shutdown_rx.recv() => {
                info!("IPC server shutting down");
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, peer)) => {
                        let ctx_clone = Arc::clone(&ctx);
                        let sub_shutdown = shutdown_rx.resubscribe();
                        tokio::spawn(async move {
                            handle_connection(stream, peer, ctx_clone, sub_shutdown).await;
                        });
                    }
                    Err(e) => {
                        error!(error = %e, "IPC accept error");
                    }
                }
            }
        }
    }
    Ok(())
}

async fn handle_connection(
    stream: TcpStream,
    peer: SocketAddr,
    ctx: Arc<EngineContext>,
    mut shutdown_rx: broadcast::Receiver<()>,
) {
    let expected_token = ctx.config.auth_token.clone();
    let callback = move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        if validate_request_token(req, &expected_token) {
            Ok(resp)
        } else {
            warn!(%peer, "Rejected unauthorized IPC WebSocket client");
            let mut err = ErrorResponse::new(Some("Unauthorized IPC token".to_string()));
            *err.status_mut() = StatusCode::UNAUTHORIZED;
            Err(err)
        }
    };

    let ws_stream = match tokio_tungstenite::accept_hdr_async(stream, callback).await {
        Ok(ws) => ws,
        Err(e) => {
            debug!(%peer, error = %e, "WebSocket handshake failed");
            return;
        }
    };
    info!(%peer, "Python Brain client connected");

    let (mut ws_tx, mut ws_rx) = ws_stream.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<CoreEvent>();

    // 1. Send initial Hello handshake with monitor/DPI geometry and safety state
    let _ = out_tx.send(CoreEvent::Hello {
        protocol_version: PROTOCOL_VERSION,
        dry_run: ctx.config.dry_run,
        dpi_aware: ctx.dpi_aware,
        capture_backend: ctx.capture_backend.clone(),
        monitor: ctx.monitor,
        virtual_desktop: ctx.virtual_desktop,
        emergency_stop: ctx.safety.is_stopped(),
    });

    // 2. Forward safety events & incremental screen frames asynchronously
    let mut safety_rx = ctx.safety.subscribe();
    let mut frame_rx = ctx.frame_tx.subscribe();
    let out_tx_events = out_tx.clone();

    let writer_task = tokio::spawn(async move {
        while let Some(ev) = out_rx.recv().await {
            match serde_json::to_string(&ev) {
                Ok(text) => {
                    if ws_tx.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
                Err(e) => error!(error = %e, "Failed to serialize CoreEvent"),
            }
        }
    });

    loop {
        tokio::select! {
            _ = shutdown_rx.recv() => break,
            Ok(sig) = safety_rx.recv() => {
                if out_tx_events.send(CoreEvent::SafetyEvent {
                    emergency_stop: sig.emergency_stop,
                    reason: sig.reason,
                    timestamp_ms: sig.timestamp_ms,
                }).is_err() {
                    break;
                }
            }
            frame_res = frame_rx.recv() => {
                match frame_res {
                    Ok(pkt) => {
                        if out_tx_events.send(CoreEvent::Frame {
                            frame_id: pkt.frame_id,
                            timestamp_ms: pkt.timestamp_ms,
                            backend: pkt.backend,
                            physical_width: pkt.physical_width,
                            physical_height: pkt.physical_height,
                            encoded_width: pkt.encoded_width,
                            encoded_height: pkt.encoded_height,
                            mime_type: pkt.mime_type,
                            dirty_rect_count: pkt.dirty_rect_count,
                            dirty_ratio: pkt.dirty_ratio,
                            capture_latency_ms: pkt.capture_latency_ms,
                            image_base64: pkt.image_base64,
                        }).is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        // Drop stale frames automatically — never build up a backlog!
                        debug!(skipped, "Dropped stale screen frames for slow consumer");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            maybe_msg = ws_rx.next() => {
                match maybe_msg {
                    Some(Ok(Message::Text(text))) => {
                        dispatch_command(&text, &ctx, &out_tx).await;
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        debug!(%peer, error = %e, "WebSocket read error");
                        break;
                    }
                }
            }
        }
    }

    drop(out_tx);
    drop(out_tx_events);
    let _ = writer_task.await;
    info!(%peer, "Python Brain client disconnected");
}

async fn dispatch_command(
    raw_json: &str,
    ctx: &Arc<EngineContext>,
    out_tx: &mpsc::UnboundedSender<CoreEvent>,
) {
    let cmd: BrainCommand = match serde_json::from_str(raw_json) {
        Ok(c) => c,
        Err(e) => {
            let _ = out_tx.send(CoreEvent::Error {
                request_id: None,
                message: format!("Invalid BrainCommand JSON: {e}"),
            });
            return;
        }
    };

    match cmd {
        BrainCommand::Ping { request_id } => {
            let _ = out_tx.send(CoreEvent::Ack {
                request_id,
                ok: true,
                message: "pong".to_string(),
            });
        }
        BrainCommand::EmergencyStop { request_id } => {
            ctx.safety.trigger_stop(SafetyReason::ManualStop);
            let _ = out_tx.send(CoreEvent::Ack {
                request_id,
                ok: true,
                message: "EMERGENCY_STOP activated".to_string(),
            });
        }
        BrainCommand::ResetEmergencyStop { request_id } => {
            ctx.safety.reset();
            let _ = out_tx.send(CoreEvent::Ack {
                request_id,
                ok: true,
                message: "EMERGENCY_STOP cleared".to_string(),
            });
        }
        BrainCommand::RequestFrame { request_id } => {
            let _ = ctx.force_frame_tx.send(());
            let _ = out_tx.send(CoreEvent::Ack {
                request_id,
                ok: true,
                message: "frame_requested".to_string(),
            });
        }
        BrainCommand::RequestCrop {
            request_id,
            box_norm,
        } => {
            let Some(cached) = ctx.frame_store.latest() else {
                let _ = out_tx.send(CoreEvent::Error {
                    request_id: Some(request_id),
                    message: "No cached frame available yet for crop".to_string(),
                });
                return;
            };
            let mon = ctx.monitor;
            let tx = out_tx.clone();
            // Non-blocking concurrent read dispatch: never stall RequestFrame or EmergencyStop behind PNG crop!
            tokio::spawn(async move {
                let res = tokio::task::spawn_blocking(move || {
                    encode_highres_crop_png(&cached, &mon, box_norm)
                        .map(|(pbox, b64)| (cached.frame_id, pbox, b64))
                })
                .await;

                match res {
                    Ok(Ok((frame_id, physical_box, image_base64))) => {
                        let _ = tx.send(CoreEvent::CropResult {
                            request_id,
                            frame_id,
                            box_norm,
                            physical_box,
                            mime_type: "image/png".to_string(),
                            image_base64,
                        });
                    }
                    Ok(Err(e)) => {
                        let _ = tx.send(CoreEvent::Error {
                            request_id: Some(request_id),
                            message: e,
                        });
                    }
                    Err(e) => {
                        let _ = tx.send(CoreEvent::Error {
                            request_id: Some(request_id),
                            message: format!("crop worker panicked: {e}"),
                        });
                    }
                }
            });
        }
        BrainCommand::RequestUia {
            request_id,
            max_elements,
        } => {
            let mon = ctx.monitor;
            let limit = max_elements.unwrap_or(80);
            let tx = out_tx.clone();
            // Non-blocking concurrent UIA dispatch: lets screen_observe overlap Frame + UIA and keeps E-Stop instant!
            tokio::spawn(async move {
                let res = tokio::task::spawn_blocking(move || capture_uia_snapshot(&mon, limit)).await;
                match res {
                    Ok((foreground, elements)) => {
                        let _ = tx.send(CoreEvent::UiaSnapshot {
                            request_id,
                            foreground,
                            elements,
                        });
                    }
                    Err(e) => {
                        let _ = tx.send(CoreEvent::Error {
                            request_id: Some(request_id),
                            message: format!("UIA worker failed: {e}"),
                        });
                    }
                }
            });
        }
        BrainCommand::SetOverlay { request_id, state } => {
            ctx.overlay.update(state);
            let _ = out_tx.send(CoreEvent::Ack {
                request_id,
                ok: true,
                message: "overlay_updated".to_string(),
            });
        }
        BrainCommand::ClearOverlay { request_id } => {
            ctx.overlay.clear();
            let _ = out_tx.send(CoreEvent::Ack {
                request_id,
                ok: true,
                message: "overlay_cleared".to_string(),
            });
        }
        BrainCommand::ExecuteAction { request_id, action } => {
            let exec = Arc::clone(&ctx.executor);
            let res = tokio::task::spawn_blocking(move || exec.execute(&action)).await;
            match res {
                Ok(outcome) => {
                    let _ = out_tx.send(CoreEvent::ActionResult {
                        request_id,
                        ok: outcome.ok,
                        dry_run: outcome.dry_run,
                        blocked_by_emergency_stop: outcome.blocked_by_emergency_stop,
                        message: outcome.message,
                    });
                }
                Err(e) => {
                    let _ = out_tx.send(CoreEvent::Error {
                        request_id: Some(request_id),
                        message: format!("Input executor panicked: {e}"),
                    });
                }
            }
        }
    }
}
