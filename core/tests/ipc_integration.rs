use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;

use veripane_core::capture::{CapturedFramePacket, FrameStore};
use veripane_core::config::EngineConfig;
use veripane_core::input::InputExecutor;
use veripane_core::ipc::{run_ipc_on_listener, EngineContext};
use veripane_core::overlay::OverlayManager;
use veripane_core::protocol::{
    Action, BrainCommand, CoreEvent, MonitorInfo, MouseButton, VirtualDesktopInfo,
};
use veripane_core::safety::SafetyController;

fn make_test_context(token: &str) -> Arc<EngineContext> {
    let monitor = MonitorInfo {
        index: 0,
        left: 0,
        top: 0,
        width: 2560,
        height: 1440,
        dpi_x: 144,
        dpi_y: 144,
        is_primary: true,
    };
    let vdesk = VirtualDesktopInfo {
        left: 0,
        top: 0,
        width: 2560,
        height: 1440,
    };
    let safety = SafetyController::new(14, 1000);
    safety.reset();
    let executor = Arc::new(InputExecutor::new(true, monitor, vdesk, Arc::clone(&safety)));
    let overlay = OverlayManager::new_disabled();
    let frame_store = FrameStore::new();
    let (frame_tx, _) = broadcast::channel::<CapturedFramePacket>(4);
    let (force_frame_tx, _force_rx) = mpsc::unbounded_channel();

    let mut config = EngineConfig::default();
    config.auth_token = token.to_string();
    config.dry_run = true;
    config.enable_hooks = false;
    config.enable_overlay = false;

    Arc::new(EngineContext {
        config,
        dpi_aware: true,
        capture_backend: "mock".to_string(),
        monitor,
        virtual_desktop: vdesk,
        safety,
        executor,
        overlay,
        frame_store,
        frame_tx,
        force_frame_tx,
    })
}

#[tokio::test]
async fn ipc_enforces_token_and_handles_dry_run_and_emergency_stop() {
    let ctx = make_test_context("secret-test-token");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (shutdown_tx, shutdown_rx) = broadcast::channel(2);

    let server_task = tokio::spawn(run_ipc_on_listener(listener, Arc::clone(&ctx), shutdown_rx));

    // 1. Unauthorized connection must be rejected
    let bad_url = format!("ws://127.0.0.1:{port}/ws?token=wrong");
    assert!(connect_async(&bad_url).await.is_err());

    // 2. Authorized connection receives Hello immediately
    let good_url = format!("ws://127.0.0.1:{port}/ws?token=secret-test-token");
    let (mut ws, _) = connect_async(&good_url).await.unwrap();

    let hello_msg = ws.next().await.unwrap().unwrap();
    let hello: CoreEvent = serde_json::from_str(hello_msg.to_text().unwrap()).unwrap();
    match hello {
        CoreEvent::Hello { dry_run, dpi_aware, .. } => {
            assert!(dry_run);
            assert!(dpi_aware);
        }
        other => panic!("expected Hello, got {other:?}"),
    }

    // 3. Dry-run ExecuteAction succeeds without touching OS input
    let click_cmd = BrainCommand::ExecuteAction {
        request_id: "r1".into(),
        action: Action::Click {
            x: 500,
            y: 500,
            button: MouseButton::Left,
            clicks: 1,
        },
    };
    ws.send(Message::Text(serde_json::to_string(&click_cmd).unwrap().into()))
        .await
        .unwrap();
    let res_msg = ws.next().await.unwrap().unwrap();
    let res: CoreEvent = serde_json::from_str(res_msg.to_text().unwrap()).unwrap();
    match res {
        CoreEvent::ActionResult {
            request_id,
            ok,
            dry_run,
            blocked_by_emergency_stop,
            ..
        } => {
            assert_eq!(request_id, "r1");
            assert!(ok);
            assert!(dry_run);
            assert!(!blocked_by_emergency_stop);
        }
        other => panic!("expected ActionResult, got {other:?}"),
    }

    // 4. Trigger EMERGENCY_STOP -> subsequent action must be blocked
    let stop_cmd = BrainCommand::EmergencyStop {
        request_id: "r2".into(),
    };
    ws.send(Message::Text(serde_json::to_string(&stop_cmd).unwrap().into()))
        .await
        .unwrap();

    // Receive Ack and SafetyEvent (order may interleave)
    let mut got_safety = false;
    let mut got_ack = false;
    for _ in 0..2 {
        let m = ws.next().await.unwrap().unwrap();
        match serde_json::from_str::<CoreEvent>(m.to_text().unwrap()).unwrap() {
            CoreEvent::SafetyEvent { emergency_stop, .. } => {
                assert!(emergency_stop);
                got_safety = true;
            }
            CoreEvent::Ack { request_id, ok, .. } => {
                assert_eq!(request_id, "r2");
                assert!(ok);
                got_ack = true;
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }
    assert!(got_safety && got_ack);

    let blocked_cmd = BrainCommand::ExecuteAction {
        request_id: "r3".into(),
        action: Action::Click {
            x: 200,
            y: 200,
            button: MouseButton::Left,
            clicks: 1,
        },
    };
    ws.send(Message::Text(serde_json::to_string(&blocked_cmd).unwrap().into()))
        .await
        .unwrap();
    let blocked_msg = ws.next().await.unwrap().unwrap();
    match serde_json::from_str::<CoreEvent>(blocked_msg.to_text().unwrap()).unwrap() {
        CoreEvent::ActionResult {
            request_id,
            ok,
            blocked_by_emergency_stop,
            ..
        } => {
            assert_eq!(request_id, "r3");
            assert!(!ok);
            assert!(blocked_by_emergency_stop);
        }
        other => panic!("expected blocked ActionResult, got {other:?}"),
    }

    let _ = ws.close(None).await;
    let _ = shutdown_tx.send(());
    let _ = server_task.await;
}
