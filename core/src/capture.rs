use std::io::Cursor;
use std::sync::Arc;
use std::time::Instant;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::imageops::FilterType;
use image::{ExtendedColorType, ImageEncoder, RgbImage};
use parking_lot::RwLock;
use tracing::{debug, info, warn};

use crate::dpi::norm_box_to_monitor_local_px;
use crate::protocol::MonitorInfo;
use crate::safety::now_epoch_ms;

/// Cached full-resolution native frame stored in memory for zero-latency Stage-2 ROI crops.
#[derive(Clone)]
pub struct CachedFrame {
    pub frame_id: u64,
    pub timestamp_ms: u64,
    pub backend: String,
    pub image: Arc<RgbImage>,
}

/// Output of a single capture poll when visual changes exceed the dirty threshold (or forced).
#[derive(Debug, Clone)]
pub struct CapturedFramePacket {
    pub frame_id: u64,
    pub timestamp_ms: u64,
    pub backend: String,
    pub physical_width: u32,
    pub physical_height: u32,
    pub encoded_width: u32,
    pub encoded_height: u32,
    pub mime_type: String,
    pub dirty_rect_count: usize,
    pub dirty_ratio: f32,
    pub capture_latency_ms: f32,
    pub image_base64: String,
}

/// Pure dirty-rectangle ratio calculator (sum of clamped dirty/move rect areas / total frame area).
pub fn compute_dirty_ratio(rects: &[(i32, i32, i32, i32)], width: u32, height: u32) -> f32 {
    let total = (width as u64).saturating_mul(height as u64);
    if total == 0 || rects.is_empty() {
        return 0.0;
    }
    let mut dirty_area: u64 = 0;
    for &(l, t, r, b) in rects {
        let w = (r - l).max(0) as u64;
        let h = (b - t).max(0) as u64;
        dirty_area = dirty_area.saturating_add(w.saturating_mul(h));
    }
    ((dirty_area as f64) / (total as f64)).clamp(0.0, 1.0) as f32
}

/// Fast strided pixel diff ratio between two same-size RGB buffers (used by GDI fallback & dedup).
pub fn compute_sampled_diff_ratio(prev: &[u8], curr: &[u8], stride_pixels: usize, channel_tol: u8) -> f32 {
    if prev.len() != curr.len() || curr.len() < 3 {
        return 1.0;
    }
    let step = (stride_pixels.max(1)) * 3;
    let mut sampled: u64 = 0;
    let mut changed: u64 = 0;
    let mut i = 0;
    while i + 2 < curr.len() {
        sampled += 1;
        let dr = prev[i].abs_diff(curr[i]);
        let dg = prev[i + 1].abs_diff(curr[i + 1]);
        let db = prev[i + 2].abs_diff(curr[i + 2]);
        if dr > channel_tol || dg > channel_tol || db > channel_tol {
            changed += 1;
        }
        i += step;
    }
    if sampled == 0 {
        0.0
    } else {
        (changed as f32) / (sampled as f32)
    }
}

/// Converts BGRA8 row-strided GPU/GDI pixel data into a tight `RgbImage`.
pub fn bgra_to_rgb_image(bgra: &[u8], width: u32, height: u32, row_pitch: usize) -> RgbImage {
    let w = width as usize;
    let h = height as usize;
    let mut rgb = vec![0u8; w * h * 3];
    for y in 0..h {
        let src_row = &bgra[y * row_pitch..y * row_pitch + w * 4];
        let dst_row = &mut rgb[y * w * 3..(y + 1) * w * 3];
        for x in 0..w {
            let s = x * 4;
            let d = x * 3;
            dst_row[d] = src_row[s + 2];     // R
            dst_row[d + 1] = src_row[s + 1]; // G
            dst_row[d + 2] = src_row[s];     // B
        }
    }
    RgbImage::from_raw(width, height, rgb).expect("valid RGB buffer size")
}

/// Encodes a scaled streaming JPEG frame for low-latency VLM ingestion.
pub fn encode_stream_jpeg(
    img: &RgbImage,
    scale_width: u32,
    quality: u8,
) -> Result<(u32, u32, String), String> {
    let (w, h) = img.dimensions();
    let resized;
    let target: &RgbImage = if scale_width > 0 && w > scale_width {
        let new_h = ((h as f64) * (scale_width as f64) / (w as f64)).round().max(1.0) as u32;
        resized = image::imageops::resize(img, scale_width, new_h, FilterType::Triangle);
        &resized
    } else {
        img
    };

    let (ew, eh) = target.dimensions();
    let mut buf = Vec::with_capacity((ew * eh / 6) as usize);
    let mut encoder = JpegEncoder::new_with_quality(&mut buf, quality.clamp(10, 100));
    encoder
        .encode(target.as_raw(), ew, eh, ExtendedColorType::Rgb8)
        .map_err(|e| format!("jpeg encode failed: {e}"))?;
    Ok((ew, eh, BASE64.encode(&buf)))
}

/// Crops a lossless PNG high-resolution ROI from a cached native frame for Stage-2 precision grounding.
pub fn encode_highres_crop_png(
    cached: &CachedFrame,
    monitor: &MonitorInfo,
    box_norm: [u32; 4],
) -> Result<([i32; 4], String), String> {
    let local = norm_box_to_monitor_local_px(box_norm, monitor);
    let [x1, y1, x2, y2] = local;
    let cw = (x2 - x1).max(1);
    let ch = (y2 - y1).max(1);

    let (img_w, img_h) = cached.image.dimensions();
    let safe_x1 = x1.min(img_w.saturating_sub(1));
    let safe_y1 = y1.min(img_h.saturating_sub(1));
    let safe_cw = cw.min(img_w.saturating_sub(safe_x1)).max(1);
    let safe_ch = ch.min(img_h.saturating_sub(safe_y1)).max(1);

    let sub = image::imageops::crop_imm(cached.image.as_ref(), safe_x1, safe_y1, safe_cw, safe_ch)
        .to_image();

    let mut out = Cursor::new(Vec::new());
    let encoder = PngEncoder::new(&mut out);
    encoder
        .write_image(sub.as_raw(), safe_cw, safe_ch, ExtendedColorType::Rgb8)
        .map_err(|e| format!("png crop encode failed: {e}"))?;

    let phys_box = [
        monitor.left + safe_x1 as i32,
        monitor.top + safe_y1 as i32,
        monitor.left + (safe_x1 + safe_cw) as i32,
        monitor.top + (safe_y1 + safe_ch) as i32,
    ];
    Ok((phys_box, BASE64.encode(out.into_inner())))
}

/// Shared latest full-res frame store used by both the capture loop and IPC crop requests.
#[derive(Clone, Default)]
pub struct FrameStore {
    latest: Arc<RwLock<Option<CachedFrame>>>,
}

impl FrameStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&self, frame: CachedFrame) {
        *self.latest.write() = Some(frame);
    }

    pub fn latest(&self) -> Option<CachedFrame> {
        self.latest.read().clone()
    }
}

/// Windows Desktop Capture engine preferring DXGI Desktop Duplication (hardware dirty rects)
/// and gracefully falling back to GDI BitBlt (e.g. inside Windows Sandbox or RDP).
pub struct ScreenCapturer {
    monitor: MonitorInfo,
    scale_width: u32,
    jpeg_quality: u8,
    min_dirty_ratio: f32,
    frame_seq: u64,
    prev_rgb: Option<Vec<u8>>,
    store: FrameStore,
    #[cfg(windows)]
    dxgi: Option<dxgi_impl::DxgiDuplicator>,
}

impl ScreenCapturer {
    pub fn new(
        monitor: MonitorInfo,
        scale_width: u32,
        jpeg_quality: u8,
        min_dirty_ratio: f32,
        store: FrameStore,
    ) -> Self {
        #[cfg(windows)]
        let dxgi = match dxgi_impl::DxgiDuplicator::try_new(monitor.index) {
            Ok(d) => {
                info!(
                    monitor = monitor.index,
                    width = d.width,
                    height = d.height,
                    "DXGI Desktop Duplication initialized (dirty-rect streaming enabled)"
                );
                Some(d)
            }
            Err(e) => {
                warn!(
                    error = %e,
                    "DXGI Desktop Duplication unavailable (normal in Windows Sandbox/RDP); falling back to GDI BitBlt"
                );
                None
            }
        };

        Self {
            monitor,
            scale_width,
            jpeg_quality,
            min_dirty_ratio,
            frame_seq: 0,
            prev_rgb: None,
            store,
            #[cfg(windows)]
            dxgi,
        }
    }

    pub fn backend_name(&self) -> &'static str {
        #[cfg(windows)]
        {
            if self.dxgi.is_some() {
                "dxgi"
            } else {
                "gdi_fallback"
            }
        }
        #[cfg(not(windows))]
        {
            "mock"
        }
    }

    /// Captures one frame if screen changed above `min_dirty_ratio` (or if `force == true`).
    /// Returns `Ok(None)` when the desktop is static (static-screen silence).
    pub fn capture_next(&mut self, force: bool) -> Result<Option<CapturedFramePacket>, String> {
        let start = Instant::now();

        #[cfg(windows)]
        {
            if let Some(ref mut dxgi) = self.dxgi {
                match dxgi.acquire_frame(16, force, self.min_dirty_ratio) {
                    Ok(dxgi_impl::AcquireOutcome::Static) => return Ok(None),
                    Ok(dxgi_impl::AcquireOutcome::Frame {
                        image,
                        dirty_rect_count,
                        dirty_ratio,
                    }) => {
                        return self.finalize_frame(
                            image,
                            "dxgi",
                            dirty_rect_count,
                            dirty_ratio,
                            start,
                        );
                    }
                    Err(e) if e.contains("ACCESS_LOST") => {
                        warn!("DXGI session lost (resolution/UAC/desktop switch); recreating duplicator");
                        self.dxgi = dxgi_impl::DxgiDuplicator::try_new(self.monitor.index).ok();
                    }
                    Err(e) => {
                        debug!(error = %e, "DXGI acquire error; trying GDI fallback for this tick");
                    }
                }
            }

            // GDI BitBlt fallback (works reliably inside Windows Sandbox & RDP)
            let img = gdi_impl::capture_monitor_gdi(&self.monitor)?;
            let dirty_ratio = match &self.prev_rgb {
                Some(prev) => compute_sampled_diff_ratio(prev, img.as_raw(), 17, 6),
                None => 1.0,
            };
            if !force && dirty_ratio < self.min_dirty_ratio {
                return Ok(None);
            }
            self.prev_rgb = Some(img.as_raw().clone());
            self.finalize_frame(
                img,
                "gdi_fallback",
                if dirty_ratio > 0.0 { 1 } else { 0 },
                dirty_ratio,
                start,
            )
        }

        #[cfg(not(windows))]
        {
            if !force && self.frame_seq > 0 {
                return Ok(None);
            }
            let img = RgbImage::new(
                self.monitor.width.max(1) as u32,
                self.monitor.height.max(1) as u32,
            );
            self.finalize_frame(img, "mock", 1, 1.0, start)
        }
    }

    fn finalize_frame(
        &mut self,
        image: RgbImage,
        backend: &str,
        dirty_rect_count: usize,
        dirty_ratio: f32,
        start: Instant,
    ) -> Result<Option<CapturedFramePacket>, String> {
        self.frame_seq += 1;
        let (pw, ph) = image.dimensions();
        let (ew, eh, image_base64) = encode_stream_jpeg(&image, self.scale_width, self.jpeg_quality)?;
        let ts = now_epoch_ms();
        let latency = start.elapsed().as_secs_f32() * 1000.0;

        self.store.update(CachedFrame {
            frame_id: self.frame_seq,
            timestamp_ms: ts,
            backend: backend.to_string(),
            image: Arc::new(image),
        });

        Ok(Some(CapturedFramePacket {
            frame_id: self.frame_seq,
            timestamp_ms: ts,
            backend: backend.to_string(),
            physical_width: pw,
            physical_height: ph,
            encoded_width: ew,
            encoded_height: eh,
            mime_type: "image/jpeg".to_string(),
            dirty_rect_count,
            dirty_ratio,
            capture_latency_ms: latency,
            image_base64,
        }))
    }
}

#[cfg(windows)]
mod dxgi_impl {
    use super::{bgra_to_rgb_image, compute_dirty_ratio};
    use image::RgbImage;
    use std::mem::size_of;
    use windows::core::Interface;
    use windows::Win32::Foundation::RECT;
    use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;
    use windows::Win32::Graphics::Direct3D11::{
        D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
        D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE,
        D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
    };
    use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SAMPLE_DESC};
    use windows::Win32::Graphics::Dxgi::{
        CreateDXGIFactory1, IDXGIAdapter, IDXGIAdapter1, IDXGIFactory1, IDXGIOutput1,
        IDXGIOutputDuplication, IDXGIResource, DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_WAIT_TIMEOUT,
        DXGI_OUTDUPL_FRAME_INFO, DXGI_OUTDUPL_MOVE_RECT,
    };

    pub enum AcquireOutcome {
        Static,
        Frame {
            image: RgbImage,
            dirty_rect_count: usize,
            dirty_ratio: f32,
        },
    }

    pub struct DxgiDuplicator {
        device: ID3D11Device,
        context: ID3D11DeviceContext,
        duplication: IDXGIOutputDuplication,
        staging: ID3D11Texture2D,
        pub width: u32,
        pub height: u32,
        has_initial_frame: bool,
    }

    impl DxgiDuplicator {
        pub fn try_new(monitor_index: usize) -> Result<Self, String> {
            unsafe {
                let factory: IDXGIFactory1 = CreateDXGIFactory1()
                    .map_err(|e| format!("CreateDXGIFactory1 failed: {e}"))?;

                let mut global_output_idx = 0usize;
                let mut adapter_idx = 0u32;

                while let Ok(adapter) = factory.EnumAdapters1(adapter_idx) {
                    adapter_idx += 1;
                    let mut output_idx = 0u32;
                    while let Ok(output) = adapter.EnumOutputs(output_idx) {
                        output_idx += 1;
                        if global_output_idx == monitor_index {
                            return Self::init_on_output(adapter, output);
                        }
                        global_output_idx += 1;
                    }
                }
                Err(format!("DXGI output index {monitor_index} not found"))
            }
        }

        unsafe fn init_on_output(
            adapter: IDXGIAdapter1,
            output: windows::Win32::Graphics::Dxgi::IDXGIOutput,
        ) -> Result<Self, String> {
            let mut device: Option<ID3D11Device> = None;
            let mut context: Option<ID3D11DeviceContext> = None;

            let base_adapter: IDXGIAdapter = adapter
                .cast()
                .map_err(|e| format!("IDXGIAdapter cast failed: {e}"))?;
            let out_desc = output
                .GetDesc()
                .map_err(|e| format!("IDXGIOutput::GetDesc failed: {e}"))?;
            let rc = out_desc.DesktopCoordinates;
            let width = (rc.right - rc.left).max(1) as u32;
            let height = (rc.bottom - rc.top).max(1) as u32;

            D3D11CreateDevice(
                &base_adapter,
                D3D_DRIVER_TYPE_UNKNOWN,
                None,
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .map_err(|e| format!("D3D11CreateDevice failed: {e}"))?;

            let device = device.ok_or("D3D11CreateDevice returned null device")?;
            let context = context.ok_or("D3D11CreateDevice returned null context")?;

            let output1: IDXGIOutput1 = output
                .cast()
                .map_err(|e| format!("IDXGIOutput1 cast failed: {e}"))?;
            let duplication = output1
                .DuplicateOutput(&device)
                .map_err(|e| format!("DuplicateOutput failed: {e}"))?;

            let staging_desc = D3D11_TEXTURE2D_DESC {
                Width: width,
                Height: height,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_STAGING,
                BindFlags: 0,
                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                MiscFlags: 0,
            };

            let mut staging: Option<ID3D11Texture2D> = None;
            device
                .CreateTexture2D(&staging_desc, None, Some(&mut staging))
                .map_err(|e| format!("CreateTexture2D staging failed: {e}"))?;
            let staging = staging.ok_or("CreateTexture2D returned null staging texture")?;

            Ok(Self {
                device,
                context,
                duplication,
                staging,
                width,
                height,
                has_initial_frame: false,
            })
        }

        pub fn acquire_frame(
            &mut self,
            timeout_ms: u32,
            force: bool,
            min_dirty_ratio: f32,
        ) -> Result<AcquireOutcome, String> {
            unsafe {
                let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
                let mut desktop_resource: Option<IDXGIResource> = None;

                let res = self.duplication.AcquireNextFrame(
                    timeout_ms,
                    &mut frame_info,
                    &mut desktop_resource,
                );

                if let Err(err) = res {
                    if err.code() == DXGI_ERROR_WAIT_TIMEOUT {
                        return Ok(AcquireOutcome::Static);
                    }
                    if err.code() == DXGI_ERROR_ACCESS_LOST {
                        return Err("DXGI_ERROR_ACCESS_LOST".to_string());
                    }
                    return Err(format!("AcquireNextFrame failed: {err}"));
                }

                // Always release the DXGI desktop frame before returning!
                let outcome = (|| -> Result<AcquireOutcome, String> {
                    let mut dirty_rects_tuples: Vec<(i32, i32, i32, i32)> = Vec::new();
                    let metadata_bytes = frame_info.TotalMetadataBufferSize as usize;

                    if metadata_bytes > 0 {
                        // Collect move rects
                        let mut move_buf =
                            vec![DXGI_OUTDUPL_MOVE_RECT::default(); (metadata_bytes / size_of::<DXGI_OUTDUPL_MOVE_RECT>()).max(1)];
                        let mut move_bytes_req: u32 = 0;
                        if self
                            .duplication
                            .GetFrameMoveRects(
                                (move_buf.len() * size_of::<DXGI_OUTDUPL_MOVE_RECT>()) as u32,
                                move_buf.as_mut_ptr(),
                                &mut move_bytes_req,
                            )
                            .is_ok()
                        {
                            let count = move_bytes_req as usize / size_of::<DXGI_OUTDUPL_MOVE_RECT>();
                            for mv in &move_buf[..count] {
                                let r = mv.DestinationRect;
                                dirty_rects_tuples.push((r.left, r.top, r.right, r.bottom));
                            }
                        }

                        // Collect dirty rects
                        let mut dirty_buf =
                            vec![RECT::default(); (metadata_bytes / size_of::<RECT>()).max(1)];
                        let mut dirty_bytes_req: u32 = 0;
                        if self
                            .duplication
                            .GetFrameDirtyRects(
                                (dirty_buf.len() * size_of::<RECT>()) as u32,
                                dirty_buf.as_mut_ptr(),
                                &mut dirty_bytes_req,
                            )
                            .is_ok()
                        {
                            let count = dirty_bytes_req as usize / size_of::<RECT>();
                            for r in &dirty_buf[..count] {
                                dirty_rects_tuples.push((r.left, r.top, r.right, r.bottom));
                            }
                        }
                    }

                    let dirty_ratio = if !self.has_initial_frame || force {
                        1.0
                    } else if frame_info.AccumulatedFrames == 0 && dirty_rects_tuples.is_empty() {
                        0.0
                    } else if dirty_rects_tuples.is_empty() {
                        // Pointer-only update or full-frame update without metadata
                        if frame_info.LastPresentTime != 0 {
                            1.0
                        } else {
                            0.0
                        }
                    } else {
                        compute_dirty_ratio(&dirty_rects_tuples, self.width, self.height)
                    };

                    if !force && self.has_initial_frame && dirty_ratio < min_dirty_ratio {
                        return Ok(AcquireOutcome::Static);
                    }

                    let resource = desktop_resource.ok_or("null desktop resource")?;
                    let tex: ID3D11Texture2D = resource
                        .cast()
                        .map_err(|e| format!("cast to ID3D11Texture2D failed: {e}"))?;

                    self.context.CopyResource(&self.staging, &tex);

                    let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                    self.context
                        .Map(&self.staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                        .map_err(|e| format!("Map staging texture failed: {e}"))?;

                    let pitch = mapped.RowPitch as usize;
                    let slice = std::slice::from_raw_parts(
                        mapped.pData as *const u8,
                        pitch * (self.height as usize),
                    );
                    let image = bgra_to_rgb_image(slice, self.width, self.height, pitch);
                    self.context.Unmap(&self.staging, 0);
                    self.has_initial_frame = true;

                    Ok(AcquireOutcome::Frame {
                        image,
                        dirty_rect_count: dirty_rects_tuples.len(),
                        dirty_ratio,
                    })
                })();

                let _ = self.duplication.ReleaseFrame();
                // Keep device alive reference
                let _ = &self.device;
                outcome
            }
        }
    }
}

#[cfg(windows)]
mod gdi_impl {
    use super::bgra_to_rgb_image;
    use crate::protocol::MonitorInfo;
    use image::RgbImage;
    use std::mem::size_of;
    use windows::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
        GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
        SRCCOPY,
    };

    pub fn capture_monitor_gdi(monitor: &MonitorInfo) -> Result<RgbImage, String> {
        let width = monitor.width.max(1);
        let height = monitor.height.max(1);
        unsafe {
            let hdc_screen = GetDC(None);
            if hdc_screen.is_invalid() {
                return Err("GetDC(None) failed".into());
            }
            let hdc_mem = CreateCompatibleDC(hdc_screen);
            let hbm = CreateCompatibleBitmap(hdc_screen, width, height);
            let old_obj = SelectObject(hdc_mem, hbm.into());

            let blt_res = BitBlt(
                hdc_mem,
                0,
                0,
                width,
                height,
                hdc_screen,
                monitor.left,
                monitor.top,
                SRCCOPY,
            );

            let mut bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: width,
                    biHeight: -height, // top-down DIB
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };

            let mut buf = vec![0u8; (width as usize) * (height as usize) * 4];
            let lines = if blt_res.is_ok() {
                GetDIBits(
                    hdc_mem,
                    hbm,
                    0,
                    height as u32,
                    Some(buf.as_mut_ptr() as *mut _),
                    &mut bmi,
                    DIB_RGB_COLORS,
                )
            } else {
                0
            };

            SelectObject(hdc_mem, old_obj);
            let _ = DeleteObject(hbm.into());
            let _ = DeleteDC(hdc_mem);
            ReleaseDC(None, hdc_screen);

            if lines == 0 {
                return Err("GDI BitBlt/GetDIBits failed".into());
            }

            Ok(bgra_to_rgb_image(
                &buf,
                width as u32,
                height as u32,
                (width as usize) * 4,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dirty_ratio_calculation_handles_static_and_partial() {
        assert_eq!(compute_dirty_ratio(&[], 1920, 1080), 0.0);
        // Half-width strip = 50% dirty
        let r = compute_dirty_ratio(&[(0, 0, 960, 1080)], 1920, 1080);
        assert!((r - 0.5).abs() < 1e-4);
    }

    #[test]
    fn sampled_diff_detects_static_vs_changed() {
        let a = vec![120u8; 300 * 3];
        let mut b = a.clone();
        assert_eq!(compute_sampled_diff_ratio(&a, &b, 5, 4), 0.0);
        // Modify half the pixels beyond tolerance
        for p in b.iter_mut().take(150 * 3) {
            *p = 250;
        }
        let ratio = compute_sampled_diff_ratio(&a, &b, 5, 4);
        assert!(ratio > 0.45 && ratio < 0.55);
    }

    #[test]
    fn jpeg_encode_and_highres_png_crop_work() {
        let mut img = RgbImage::new(200, 100);
        for (x, y, px) in img.enumerate_pixels_mut() {
            *px = image::Rgb([(x % 255) as u8, (y % 255) as u8, 128]);
        }
        let (ew, eh, b64) = encode_stream_jpeg(&img, 100, 80).unwrap();
        assert_eq!((ew, eh), (100, 50));
        assert!(!b64.is_empty());

        let mon = MonitorInfo {
            index: 0,
            left: 0,
            top: 0,
            width: 200,
            height: 100,
            dpi_x: 96,
            dpi_y: 96,
            is_primary: true,
        };
        let cached = CachedFrame {
            frame_id: 1,
            timestamp_ms: 0,
            backend: "test".into(),
            image: Arc::new(img),
        };
        let (phys_box, crop_b64) = encode_highres_crop_png(&cached, &mon, [250, 250, 750, 750]).unwrap();
        assert_eq!(phys_box, [50, 25, 150, 75]);
        assert!(!crop_b64.is_empty());
    }
}
