use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use tokio::sync::broadcast;
use tracing::{info, warn};

use crate::protocol::SafetyReason;

/// Global hardware-level emergency stop flag checked before every `SendInput` call.
/// Set immediately from the high-priority WH_MOUSE_LL / WH_KEYBOARD_LL hook thread.
pub static EMERGENCY_STOP: AtomicBool = AtomicBool::new(false);

/// Win32 MSLLHOOKSTRUCT::flags bit indicating an event injected via SendInput.
pub const LLMHF_INJECTED_FLAG: u32 = 0x0000_0001;
/// Win32 MSLLHOOKSTRUCT::flags bit indicating injection from a lower integrity process.
pub const LLMHF_LOWER_IL_INJECTED_FLAG: u32 = 0x0000_0002;
/// Win32 KBDLLHOOKSTRUCT::flags bit indicating a key event injected via SendInput.
pub const LLKHF_INJECTED_FLAG: u32 = 0x0000_0010;
/// Win32 VK_ESCAPE virtual key code.
pub const VK_ESCAPE_CODE: u32 = 0x1B;
/// Win32 VK_F8 backup emergency-stop virtual key code.
pub const VK_F8_CODE: u32 = 0x77;

#[derive(Debug, Clone)]
pub struct SafetySignal {
    pub emergency_stop: bool,
    pub reason: SafetyReason,
    pub timestamp_ms: u64,
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Pure, deterministic detector for human physical override events.
/// Separated from OS hooks so every edge case can be exhaustively unit-tested.
#[derive(Debug)]
pub struct HumanOverrideDetector {
    mouse_threshold_px: i32,
    double_esc_window_ms: u64,
    anchor_mouse: Option<(i32, i32)>,
    last_esc_down_ms: Option<u64>,
}

impl HumanOverrideDetector {
    pub fn new(mouse_threshold_px: i32, double_esc_window_ms: u64) -> Self {
        Self {
            mouse_threshold_px: mouse_threshold_px.max(1),
            double_esc_window_ms: double_esc_window_ms.max(100),
            anchor_mouse: None,
            last_esc_down_ms: None,
        }
    }

    /// Resets anchor coordinates and escape timer (called when re-arming after a reset).
    pub fn reset(&mut self) {
        self.anchor_mouse = None;
        self.last_esc_down_ms = None;
    }

    /// Evaluates a low-level mouse hook event.
    /// Returns `Some(SafetyReason::HumanMouseOverride)` if physical user activity is detected.
    pub fn on_mouse_event(
        &mut self,
        x: i32,
        y: i32,
        flags: u32,
        is_move: bool,
        is_button_down: bool,
    ) -> Option<SafetyReason> {
        let is_injected = (flags & (LLMHF_INJECTED_FLAG | LLMHF_LOWER_IL_INJECTED_FLAG)) != 0;
        if is_injected {
            // Update anchor so subsequent small physical jitter doesn't falsely trip
            // right after an AI-injected cursor jump.
            self.anchor_mouse = Some((x, y));
            return None;
        }

        // Any physical human button press immediately yields control back to the user.
        if is_button_down {
            self.anchor_mouse = Some((x, y));
            return Some(SafetyReason::HumanMouseOverride);
        }

        if is_move {
            match self.anchor_mouse {
                None => {
                    self.anchor_mouse = Some((x, y));
                }
                Some((ax, ay)) => {
                    let dx = (x - ax).abs();
                    let dy = (y - ay).abs();
                    if dx >= self.mouse_threshold_px || dy >= self.mouse_threshold_px {
                        self.anchor_mouse = Some((x, y));
                        return Some(SafetyReason::HumanMouseOverride);
                    }
                }
            }
        }
        None
    }

    /// Evaluates a low-level keyboard hook event.
    /// Returns `Some(SafetyReason::DoubleEscape)` when physical Esc is pressed twice within the window.
    pub fn on_key_event(
        &mut self,
        vk_code: u32,
        flags: u32,
        is_key_down: bool,
        now_ms: u64,
    ) -> Option<SafetyReason> {
        let is_injected = (flags & LLKHF_INJECTED_FLAG) != 0;
        if is_injected || !is_key_down {
            return None;
        }

        if vk_code == VK_F8_CODE {
            self.last_esc_down_ms = None;
            return Some(SafetyReason::F8Hotkey);
        }

        if vk_code == VK_ESCAPE_CODE {
            if let Some(prev_ms) = self.last_esc_down_ms {
                if now_ms.saturating_sub(prev_ms) <= self.double_esc_window_ms {
                    self.last_esc_down_ms = None;
                    return Some(SafetyReason::DoubleEscape);
                }
            }
            self.last_esc_down_ms = Some(now_ms);
        }
        None
    }
}

/// Manages the global EMERGENCY_STOP flag, event broadcast, and optional Win32 LL hook thread.
pub struct SafetyController {
    tx: broadcast::Sender<SafetySignal>,
    detector: Arc<Mutex<HumanOverrideDetector>>,
    #[cfg(windows)]
    hook_thread_id: Mutex<Option<u32>>,
}

static GLOBAL_SAFETY: OnceLock<Arc<SafetyController>> = OnceLock::new();

impl SafetyController {
    pub fn new(mouse_threshold_px: i32, double_esc_window_ms: u64) -> Arc<Self> {
        let (tx, _) = broadcast::channel(64);
        Arc::new(Self {
            tx,
            detector: Arc::new(Mutex::new(HumanOverrideDetector::new(
                mouse_threshold_px,
                double_esc_window_ms,
            ))),
            #[cfg(windows)]
            hook_thread_id: Mutex::new(None),
        })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<SafetySignal> {
        self.tx.subscribe()
    }

    pub fn is_stopped(&self) -> bool {
        EMERGENCY_STOP.load(Ordering::SeqCst)
    }

    /// Triggers EMERGENCY_STOP immediately and notifies all listeners.
    pub fn trigger_stop(&self, reason: SafetyReason) {
        let was_stopped = EMERGENCY_STOP.swap(true, Ordering::SeqCst);
        if !was_stopped || reason == SafetyReason::ManualStop {
            warn!(?reason, "EMERGENCY_STOP triggered — halting input injection");
            let _ = self.tx.send(SafetySignal {
                emergency_stop: true,
                reason,
                timestamp_ms: now_epoch_ms(),
            });
        }
    }

    /// Explicitly resets EMERGENCY_STOP and re-arms the human-override detector.
    pub fn reset(&self) {
        self.detector.lock().reset();
        EMERGENCY_STOP.store(false, Ordering::SeqCst);
        info!("EMERGENCY_STOP cleared and safety hooks re-armed");
        let _ = self.tx.send(SafetySignal {
            emergency_stop: false,
            reason: SafetyReason::Reset,
            timestamp_ms: now_epoch_ms(),
        });
    }

    /// Installs WH_MOUSE_LL and WH_KEYBOARD_LL on a dedicated high-priority Win32 thread.
    pub fn start_hooks(self: &Arc<Self>) {
        let _ = GLOBAL_SAFETY.set(Arc::clone(self));

        #[cfg(windows)]
        {
            use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
            use windows::Win32::System::Threading::{
                GetCurrentThread, GetCurrentThreadId, SetThreadPriority, THREAD_PRIORITY_HIGHEST,
            };
            use windows::Win32::UI::WindowsAndMessaging::{
                CallNextHookEx, DispatchMessageW, GetMessageW, SetWindowsHookExW, TranslateMessage,
                UnhookWindowsHookEx, KBDLLHOOKSTRUCT, MSG, MSLLHOOKSTRUCT, WH_KEYBOARD_LL,
                WH_MOUSE_LL, WM_KEYDOWN, WM_LBUTTONDOWN, WM_MBUTTONDOWN, WM_MOUSEMOVE,
                WM_RBUTTONDOWN, WM_SYSKEYDOWN,
            };

            unsafe extern "system" fn mouse_hook_proc(
                code: i32,
                wparam: WPARAM,
                lparam: LPARAM,
            ) -> LRESULT {
                if code >= 0 {
                    if let Some(ctrl) = GLOBAL_SAFETY.get() {
                        if !ctrl.is_stopped() {
                            let info = *(lparam.0 as *const MSLLHOOKSTRUCT);
                            let msg = wparam.0 as u32;
                            let is_move = msg == WM_MOUSEMOVE;
                            let is_button_down = msg == WM_LBUTTONDOWN
                                || msg == WM_RBUTTONDOWN
                                || msg == WM_MBUTTONDOWN;
                            let trigger = {
                                let mut det = ctrl.detector.lock();
                                det.on_mouse_event(
                                    info.pt.x,
                                    info.pt.y,
                                    info.flags,
                                    is_move,
                                    is_button_down,
                                )
                            };
                            if let Some(reason) = trigger {
                                ctrl.trigger_stop(reason);
                            }
                        }
                    }
                }
                CallNextHookEx(None, code, wparam, lparam)
            }

            unsafe extern "system" fn keyboard_hook_proc(
                code: i32,
                wparam: WPARAM,
                lparam: LPARAM,
            ) -> LRESULT {
                if code >= 0 {
                    if let Some(ctrl) = GLOBAL_SAFETY.get() {
                        let info = *(lparam.0 as *const KBDLLHOOKSTRUCT);
                        let msg = wparam.0 as u32;
                        let is_key_down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
                        let trigger = {
                            let mut det = ctrl.detector.lock();
                            det.on_key_event(
                                info.vkCode,
                                info.flags.0,
                                is_key_down,
                                now_epoch_ms(),
                            )
                        };
                        if let Some(reason) = trigger {
                            ctrl.trigger_stop(reason);
                        }
                    }
                }
                CallNextHookEx(None, code, wparam, lparam)
            }

            let ctrl_clone = Arc::clone(self);
            std::thread::Builder::new()
                .name("veripane-safety-hooks".into())
                .spawn(move || unsafe {
                    let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
                    let tid = GetCurrentThreadId();
                    *ctrl_clone.hook_thread_id.lock() = Some(tid);

                    let mouse_hook =
                        SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook_proc), None, 0);
                    let kbd_hook =
                        SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_hook_proc), None, 0);

                    match (&mouse_hook, &kbd_hook) {
                        (Ok(_), Ok(_)) => {
                            info!(thread_id = tid, "WH_MOUSE_LL and WH_KEYBOARD_LL safety hooks active");
                        }
                        _ => {
                            warn!("Failed to install one or more low-level safety hooks");
                        }
                    }

                    let mut msg = MSG::default();
                    while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }

                    if let Ok(h) = mouse_hook {
                        let _ = UnhookWindowsHookEx(h);
                    }
                    if let Ok(h) = kbd_hook {
                        let _ = UnhookWindowsHookEx(h);
                    }
                    *ctrl_clone.hook_thread_id.lock() = None;
                })
                .expect("failed to spawn safety hook thread");
        }
    }

    pub fn stop_hooks(&self) {
        #[cfg(windows)]
        {
            use windows::Win32::Foundation::{LPARAM, WPARAM};
            use windows::Win32::UI::WindowsAndMessaging::{PostThreadMessageW, WM_QUIT};
            if let Some(tid) = *self.hook_thread_id.lock() {
                unsafe {
                    let _ = PostThreadMessageW(tid, WM_QUIT, WPARAM(0), LPARAM(0));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn injected_mouse_events_never_trigger_human_override() {
        let mut det = HumanOverrideDetector::new(14, 1000);
        assert_eq!(det.on_mouse_event(100, 100, LLMHF_INJECTED_FLAG, true, false), None);
        assert_eq!(det.on_mouse_event(900, 900, LLMHF_INJECTED_FLAG, true, false), None);
        assert_eq!(det.on_mouse_event(900, 900, LLMHF_INJECTED_FLAG, false, true), None);
    }

    #[test]
    fn physical_mouse_jitter_ignored_large_move_triggers() {
        let mut det = HumanOverrideDetector::new(14, 1000);
        // First physical event establishes anchor
        assert_eq!(det.on_mouse_event(500, 500, 0, true, false), None);
        // Tiny sensor jitter within threshold does not trip
        assert_eq!(det.on_mouse_event(505, 504, 0, true, false), None);
        // Deliberate physical movement trips immediately
        assert_eq!(
            det.on_mouse_event(520, 500, 0, true, false),
            Some(SafetyReason::HumanMouseOverride)
        );
    }

    #[test]
    fn physical_mouse_click_immediately_triggers() {
        let mut det = HumanOverrideDetector::new(14, 1000);
        assert_eq!(
            det.on_mouse_event(100, 100, 0, false, true),
            Some(SafetyReason::HumanMouseOverride)
        );
    }

    #[test]
    fn double_esc_triggers_only_within_window_and_not_when_injected() {
        let mut det = HumanOverrideDetector::new(14, 1000);

        // Injected Esc never trips
        assert_eq!(det.on_key_event(VK_ESCAPE_CODE, LLKHF_INJECTED_FLAG, true, 100), None);
        assert_eq!(det.on_key_event(VK_ESCAPE_CODE, LLKHF_INJECTED_FLAG, true, 200), None);

        // Single physical Esc does not trip
        assert_eq!(det.on_key_event(VK_ESCAPE_CODE, 0, true, 1000), None);
        // Key-up ignored
        assert_eq!(det.on_key_event(VK_ESCAPE_CODE, 0, false, 1050), None);
        // Second Esc after window expires does not trip (becomes new first press)
        assert_eq!(det.on_key_event(VK_ESCAPE_CODE, 0, true, 2500), None);
        // Quick follow-up Esc within 1000ms trips!
        assert_eq!(
            det.on_key_event(VK_ESCAPE_CODE, 0, true, 2900),
            Some(SafetyReason::DoubleEscape)
        );
    }

    #[test]
    fn f8_hotkey_triggers_only_when_physical() {
        let mut det = HumanOverrideDetector::new(14, 1000);
        assert_eq!(det.on_key_event(VK_F8_CODE, LLKHF_INJECTED_FLAG, true, 100), None);
        assert_eq!(det.on_key_event(VK_F8_CODE, 0, false, 150), None);
        assert_eq!(
            det.on_key_event(VK_F8_CODE, 0, true, 200),
            Some(SafetyReason::F8Hotkey)
        );
    }
}
