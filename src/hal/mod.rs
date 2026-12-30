pub mod gpio;
pub mod hid;
pub mod keymap;
#[cfg(feature = "sg2002")]
pub mod sg2002_video;

use anyhow::Result;
use serde::Serialize;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum VideoCodec {
    H264,
    H265,
}

#[derive(Debug, Clone)]
pub struct EncodedFrame {
    pub data: Vec<u8>,
    pub timestamp_us: u64,
    pub is_idr: bool,
    pub codec: VideoCodec,
}

#[derive(Debug, Clone, Serialize)]
pub struct HdmiStatus {
    pub active: bool,
    pub signal: String,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub chip: String,
}

impl Default for HdmiStatus {
    fn default() -> Self {
        Self {
            active: false,
            signal: "unknown".to_string(),
            width: 0,
            height: 0,
            fps: 0,
            chip: "unknown".to_string(),
        }
    }
}

pub trait VideoSource: Send + Sync {
    fn supports_h265(&self) -> bool;
    fn read_frame(
        &self,
        codec: VideoCodec,
        width: u16,
        height: u16,
        bitrate_kbps: u16,
        fps: u16,
    ) -> Result<Option<EncodedFrame>>;
    fn stop_stream(&self, codec: VideoCodec);
    fn request_idr(&self, codec: VideoCodec);
    fn set_gop(&self, gop: u8);
    fn hdmi_status(&self) -> HdmiStatus;
    fn reset_hdmi(&self) -> Result<()>;
    fn shutdown(&self);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerAction {
    PowerShort,
    PowerLong,
    Reset,
}

#[derive(Debug, Clone, Serialize)]
pub struct PowerLedStatus {
    pub hw_version: String,
    pub pwr_led: bool,
    pub hdd_led: bool,
}

pub trait GpioController: Send + Sync {
    fn status(&self) -> PowerLedStatus;
    fn trigger(&self, action: PowerAction) -> Result<()>;
}

pub trait HidSink: Send + Sync {
    fn key_event(&self, vk: u16, modifiers: u8, down: bool) -> Result<()>;
    fn type_text(&self, text: &str) -> Result<()>;
    fn mouse_move_rel(&self, dx: i16, dy: i16) -> Result<()>;
    fn mouse_move_abs(&self, x: i16, y: i16, width: i16, height: i16) -> Result<()>;
    fn mouse_button(&self, button: u8, down: bool) -> Result<()>;
    fn mouse_scroll(&self, delta_v: i16, delta_h: i16) -> Result<()>;
    fn release_all(&self) -> Result<()>;
}

pub struct Hal {
    pub video: Arc<dyn VideoSource>,
    pub hid: Arc<dyn HidSink>,
    pub gpio: Arc<dyn GpioController>,
}

/// Mock video source for unit tests and QEMU smoke tests (emits minimal valid H.264/H.265 Annex-B).
pub struct MockVideoSource {
    pub h265: bool,
    frame_counter: std::sync::atomic::AtomicU64,
    idr_pending: std::sync::atomic::AtomicBool,
}

impl MockVideoSource {
    pub fn new(h265: bool) -> Self {
        Self {
            h265,
            frame_counter: std::sync::atomic::AtomicU64::new(0),
            idr_pending: std::sync::atomic::AtomicBool::new(true),
        }
    }
}

impl VideoSource for MockVideoSource {
    fn supports_h265(&self) -> bool {
        self.h265
    }

    fn read_frame(
        &self,
        codec: VideoCodec,
        _width: u16,
        _height: u16,
        _bitrate_kbps: u16,
        fps: u16,
    ) -> Result<Option<EncodedFrame>> {
        let idx = self
            .frame_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let need_idr =
            self.idr_pending
                .swap(false, std::sync::atomic::Ordering::Relaxed)
                || idx % (fps.max(1) as u64) == 0;
        let data = match (codec, need_idr) {
            (VideoCodec::H265, true) => {
                // Minimal Annex-B HEVC VPS + SPS + PPS + IDR placeholder
                vec![
                    0, 0, 0, 1, 0x40, 0x01, 0x0C, 0x01, 0, 0, 0, 1, 0x42, 0x01, 0x01, 0x01, 0, 0,
                    0, 1, 0x44, 0x01, 0xC0, 0x73, 0, 0, 0, 1, 0x26, 0x01, 0xAF, 0x06,
                ]
            }
            (VideoCodec::H265, false) => vec![0, 0, 0, 1, 0x02, 0x01, 0xD0, 0x01],
            (VideoCodec::H264, true) => {
                // Minimal Annex-B H.264 SPS + PPS + IDR placeholder
                vec![
                    0, 0, 0, 1, 0x67, 0x42, 0xC0, 0x28, 0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80, 0, 0,
                    0, 1, 0x65, 0x88, 0x84, 0x00,
                ]
            }
            (VideoCodec::H264, false) => vec![0, 0, 0, 1, 0x41, 0x9A, 0x24, 0x01],
        };
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros() as u64;
        Ok(Some(EncodedFrame {
            data,
            timestamp_us: ts,
            is_idr: need_idr,
            codec,
        }))
    }

    fn stop_stream(&self, _codec: VideoCodec) {}

    fn request_idr(&self, _codec: VideoCodec) {
        self.idr_pending
            .store(true, std::sync::atomic::Ordering::Release);
    }

    fn set_gop(&self, _gop: u8) {}

    fn hdmi_status(&self) -> HdmiStatus {
        HdmiStatus {
            active: true,
            signal: "mock-valid".to_string(),
            width: 1920,
            height: 1080,
            fps: 60,
            chip: "mock".to_string(),
        }
    }

    fn reset_hdmi(&self) -> Result<()> {
        Ok(())
    }

    fn shutdown(&self) {}
}

/// Mock HID sink that records events for testing.
#[derive(Default)]
pub struct MockHidSink {
    pub events: parking_lot::Mutex<Vec<String>>,
}

impl HidSink for MockHidSink {
    fn key_event(&self, vk: u16, modifiers: u8, down: bool) -> Result<()> {
        self.events
            .lock()
            .push(format!("key:{vk:#x}:mod{modifiers:#x}:{down}"));
        Ok(())
    }
    fn type_text(&self, text: &str) -> Result<()> {
        self.events.lock().push(format!("text:{text}"));
        Ok(())
    }
    fn mouse_move_rel(&self, dx: i16, dy: i16) -> Result<()> {
        self.events.lock().push(format!("mrel:{dx},{dy}"));
        Ok(())
    }
    fn mouse_move_abs(&self, x: i16, y: i16, w: i16, h: i16) -> Result<()> {
        self.events.lock().push(format!("mabs:{x},{y}/{w}x{h}"));
        Ok(())
    }
    fn mouse_button(&self, button: u8, down: bool) -> Result<()> {
        self.events.lock().push(format!("mbtn:{button}:{down}"));
        Ok(())
    }
    fn mouse_scroll(&self, dv: i16, dh: i16) -> Result<()> {
        self.events.lock().push(format!("mscr:{dv},{dh}"));
        Ok(())
    }
    fn release_all(&self) -> Result<()> {
        self.events.lock().push("release_all".to_string());
        Ok(())
    }
}

pub struct MockGpioController;

impl GpioController for MockGpioController {
    fn status(&self) -> PowerLedStatus {
        PowerLedStatus {
            hw_version: "mock".to_string(),
            pwr_led: true,
            hdd_led: false,
        }
    }
    fn trigger(&self, action: PowerAction) -> Result<()> {
        tracing::info!("mock gpio trigger: {:?}", action);
        Ok(())
    }
}
