# Local IPC Protocol Specification (v1)

Communication between the **Rust Native Engine (`veripane-core`)** and the **Python Agent Brain (`veripane_brain`)** runs over a loopback-only WebSocket (`ws://127.0.0.1:<port>/ws?token=<auth_token>`).

All coordinates in the high-level protocol use **normalized coordinates in `[0, 1000]`** relative to the active capture monitor (or virtual desktop) physical pixel dimensions. The Rust engine is strictly Per-Monitor DPI Aware v2 and performs all physical pixel and `[0, 65535]` virtual-desktop conversions.

## Message Envelope

Every JSON frame has a `type` discriminator field.

### 1. Core -> Brain (Events & Responses)

- `hello`: Sent immediately upon WebSocket connection.
  ```json
  {
    "type": "hello",
    "protocol_version": 1,
    "dry_run": true,
    "dpi_aware": true,
    "capture_backend": "dxgi",
    "monitor": {
      "index": 0,
      "left": 0,
      "top": 0,
      "width": 2560,
      "height": 1440,
      "dpi_x": 144,
      "dpi_y": 144
    },
    "virtual_desktop": {
      "left": 0,
      "top": 0,
      "width": 2560,
      "height": 1440
    },
    "emergency_stop": false
  }
  ```

- `frame`: Emitted asynchronously **only** when DXGI dirty rects (or diff check) detect visual change above threshold, or in response to `request_frame`.
  ```json
  {
    "type": "frame",
    "frame_id": 42,
    "timestamp_ms": 1765840000123,
    "backend": "dxgi",
    "physical_width": 2560,
    "physical_height": 1440,
    "encoded_width": 1280,
    "encoded_height": 720,
    "mime_type": "image/jpeg",
    "dirty_rect_count": 3,
    "dirty_ratio": 0.14,
    "capture_latency_ms": 9.4,
    "image_base64": "..."
  }
  ```

- `safety_event`: Emitted immediately when hardware hooks trigger or clear `EMERGENCY_STOP`.
  ```json
  {
    "type": "safety_event",
    "emergency_stop": true,
    "reason": "human_mouse_override",
    "timestamp_ms": 1765840000500
  }
  ```
  Possible `reason` values:
  - `human_mouse_override` (non-injected physical mouse moved beyond threshold)
  - `double_escape` (non-injected Esc pressed twice within configured window)
  - `manual_stop` (IPC `emergency_stop` command)
  - `reset` (explicit user/controller reset)

- `action_result`: Response to `execute_action`.
  ```json
  {
    "type": "action_result",
    "request_id": "req-1",
    "ok": true,
    "dry_run": true,
    "blocked_by_emergency_stop": false,
    "message": "dry-run simulated click at physical (1280, 720)"
  }
  ```

- `crop_result`: Response to `request_crop` (Stage-2 high-resolution lossless/high-quality ROI crop from the latest native full-res frame).
  ```json
  {
    "type": "crop_result",
    "request_id": "crop-1",
    "frame_id": 42,
    "box_norm": [400, 300, 600, 500],
    "physical_box": [1024, 432, 1536, 720],
    "mime_type": "image/png",
    "image_base64": "..."
  }
  ```

- `uia_snapshot`: Response to `request_uia`.
  ```json
  {
    "type": "uia_snapshot",
    "request_id": "uia-1",
    "foreground": {
      "hwnd": 123456,
      "pid": 9876,
      "process_name": "notepad.exe",
      "window_title": "Untitled - Notepad"
    },
    "elements": [
      {
        "name": "Save",
        "control_type": "Button",
        "automation_id": "SaveButton",
        "bbox_norm": [120, 45, 165, 72],
        "bbox_px": [307, 65, 422, 104],
        "is_enabled": true
      }
    ]
  }
  ```

- `ack`: Generic response to `set_overlay`, `clear_overlay`, `reset_emergency_stop`, `emergency_stop`, `ping`.

### 2. Brain -> Core (Commands)

- `execute_action`:
  ```json
  {
    "type": "execute_action",
    "request_id": "req-1",
    "action": {
      "kind": "click",
      "x": 500,
      "y": 500,
      "button": "left",
      "clicks": 1
    }
  }
  ```
  Supported `action.kind` variants:
  - `move`: `{ "kind": "move", "x": 500, "y": 500 }`
  - `click`: `{ "kind": "click", "x": 500, "y": 500, "button": "left"|"right"|"middle", "clicks": 1|2 }`
  - `drag`: `{ "kind": "drag", "from_x": 100, "from_y": 100, "to_x": 400, "to_y": 400, "button": "left", "duration_ms": 200 }`
  - `scroll`: `{ "kind": "scroll", "x": 500, "y": 500, "delta_x": 0, "delta_y": -360 }`
  - `type_text`: `{ "kind": "type_text", "text": "你好 VeriPane!" }` (uses `KEYEVENTF_UNICODE`)
  - `hotkey`: `{ "kind": "hotkey", "keys": ["ctrl", "s"] }` (uses ScanCodes + virtual key mapping)
  - `key_press`: `{ "kind": "key_press", "key": "enter" }`
  - `wait`: `{ "kind": "wait", "ms": 300 }`

- `request_frame`: Forces an immediate frame capture & emit even if screen is static.
- `request_crop`: `{ "type": "request_crop", "request_id": "...", "box_norm": [x1, y1, x2, y2] }`
- `request_uia`: `{ "type": "request_uia", "request_id": "...", "max_elements": 80 }`
- `set_overlay`:
  ```json
  {
    "type": "set_overlay",
    "request_id": "ov-1",
    "state": {
      "visible": true,
      "mode": "control",
      "status_text": "Clicking Save button...",
      "annotations": [
        {
          "kind": "box",
          "box_norm": [450, 450, 550, 520],
          "label": "Save",
          "color": "#00D4FF"
        }
      ],
      "countdown": null
    }
  }
  ```
  When a high-risk action requires confirmation, `countdown` is populated:
  ```json
  "countdown": {
    "title": "High-risk action blocked",
    "detail": "Hotkey Shift+Delete in explorer.exe",
    "remaining_ms": 4000,
    "total_ms": 5000
  }
  ```
- `clear_overlay`: `{ "type": "clear_overlay", "request_id": "..." }`
- `emergency_stop`: `{ "type": "emergency_stop", "request_id": "..." }`
- `reset_emergency_stop`: `{ "type": "reset_emergency_stop", "request_id": "..." }`
- `ping`: `{ "type": "ping", "request_id": "..." }`
