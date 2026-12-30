use super::{EncodedFrame, HdmiStatus, VideoCodec, VideoSource};
use anyhow::{anyhow, Context, Result};
use libloading::Library;
use parking_lot::Mutex;
use std::fs;
use std::sync::Arc;

#[repr(C)]
#[derive(Default)]
struct KvmvFrame {
    data: *mut u8,
    size: u32,
    timestamp: u64,
    token: u64,
    codec: u8,
}

type FnInit = unsafe extern "C" fn(u8);
type FnDeinit = unsafe extern "C" fn();
type FnReadImg = unsafe extern "C" fn(u16, u16, u8, u16, u16, *mut KvmvFrame) -> i32;
type FnReleaseFrame = unsafe extern "C" fn(*mut KvmvFrame);
type FnStopStream = unsafe extern "C" fn(u8);
type FnSetGop = unsafe extern "C" fn(u8);
type FnHdmiControl = unsafe extern "C" fn(u8) -> i32;
type FnHdmiSignalActive = unsafe extern "C" fn() -> u8;
type FnSupportsH265 = unsafe extern "C" fn() -> i32;
type FnRequestIdr = unsafe extern "C" fn(u8) -> i32;

struct KvmSymbols {
    _lib: Library,
    deinit: FnDeinit,
    read_img: FnReadImg,
    release_frame: FnReleaseFrame,
    stop_stream: FnStopStream,
    set_gop: FnSetGop,
    hdmi_control: FnHdmiControl,
    hdmi_signal_active: FnHdmiSignalActive,
    supports_h265: Option<FnSupportsH265>,
    request_idr: Option<FnRequestIdr>,
}

unsafe impl Send for KvmSymbols {}
unsafe impl Sync for KvmSymbols {}

pub struct Sg2002VideoSource {
    syms: Arc<Mutex<Option<KvmSymbols>>>,
    h265_capable: bool,
}

impl Sg2002VideoSource {
    pub fn open(lib_path: &str) -> Result<Self> {
        let candidates = [
            lib_path,
            "/kvmapp/moonlight/dl_lib/libkvm.so",
            "/kvmapp/server/dl_lib/libkvm.so",
            "libkvm.so",
        ];

        let mut last_err = None;
        let mut loaded = None;
        for cand in candidates {
            match unsafe { Library::new(cand) } {
                Ok(lib) => {
                    tracing::info!("Loaded SG2002 video library: {cand}");
                    loaded = Some(lib);
                    break;
                }
                Err(e) => {
                    last_err = Some(format!("{cand}: {e}"));
                }
            }
        }

        let lib = loaded.ok_or_else(|| {
            anyhow!(
                "failed to dlopen libkvm.so (last error: {})",
                last_err.unwrap_or_default()
            )
        })?;

        unsafe {
            let init: FnInit = *lib.get(b"kvmv_init\0").context("sym kvmv_init")?;
            let deinit: FnDeinit = *lib.get(b"kvmv_deinit\0").context("sym kvmv_deinit")?;
            let read_img: FnReadImg = *lib.get(b"kvmv_read_img\0").context("sym kvmv_read_img")?;
            let release_frame: FnReleaseFrame = *lib
                .get(b"kvmv_release_frame\0")
                .context("sym kvmv_release_frame")?;
            let stop_stream: FnStopStream = *lib
                .get(b"kvmv_stop_stream\0")
                .context("sym kvmv_stop_stream")?;
            let set_gop: FnSetGop = *lib.get(b"set_h264_gop\0").context("sym set_h264_gop")?;
            let hdmi_control: FnHdmiControl = *lib
                .get(b"kvmv_hdmi_control\0")
                .context("sym kvmv_hdmi_control")?;
            let hdmi_signal_active: FnHdmiSignalActive = *lib
                .get(b"kvmv_hdmi_signal_active\0")
                .context("sym kvmv_hdmi_signal_active")?;

            let supports_h265 = lib
                .get::<FnSupportsH265>(b"kvmv_supports_h265\0")
                .ok()
                .map(|s| *s);
            let request_idr = lib
                .get::<FnRequestIdr>(b"kvmv_request_idr\0")
                .ok()
                .map(|s| *s);

            let h265_capable = supports_h265.map(|f| f() != 0).unwrap_or(false);
            tracing::info!(
                "SG2002 video capabilities: H.265={}, request_idr={}",
                h265_capable,
                request_idr.is_some()
            );

            init(0);

            Ok(Self {
                syms: Arc::new(Mutex::new(Some(KvmSymbols {
                    _lib: lib,
                    deinit,
                    read_img,
                    release_frame,
                    stop_stream,
                    set_gop,
                    hdmi_control,
                    hdmi_signal_active,
                    supports_h265,
                    request_idr,
                }))),
                h265_capable,
            })
        }
    }

    fn codec_type(codec: VideoCodec) -> u8 {
        match codec {
            VideoCodec::H264 => 1,
            VideoCodec::H265 => 2,
        }
    }

    fn parse_lontium_status(raw: &str) -> HdmiStatus {
        let mut status = HdmiStatus::default();
        let mut in_csi = false;
        let mut in_input = false;
        for line in raw.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                in_csi = line == "[csi]";
                in_input = line == "[input]";
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let k = k.trim();
            let v = v.trim();
            match k {
                "chip" => status.chip = v.to_string(),
                "signal" => {
                    status.signal = v.to_string();
                    status.active = v == "valid";
                }
                "width" if in_csi || (!in_input && status.width == 0) => {
                    if let Ok(w) = v.parse() {
                        status.width = w;
                    }
                }
                "height" if in_csi || (!in_input && status.height == 0) => {
                    if let Ok(h) = v.parse() {
                        status.height = h;
                    }
                }
                "fps_millihz" if in_csi || (!in_input && status.fps == 0) => {
                    if let Ok(mhz) = v.parse::<u32>() {
                        if mhz > 0 {
                            status.fps = (mhz + 500) / 1000;
                        }
                    }
                }
                "csi_width" => {
                    if let Ok(w) = v.parse() {
                        status.width = w;
                    }
                }
                "csi_height" => {
                    if let Ok(h) = v.parse() {
                        status.height = h;
                    }
                }
                "csi_fps_millihz" => {
                    if let Ok(mhz) = v.parse::<u32>() {
                        if mhz > 0 {
                            status.fps = (mhz + 500) / 1000;
                        }
                    }
                }
                _ => {}
            }
        }
        status
    }
}

impl VideoSource for Sg2002VideoSource {
    fn supports_h265(&self) -> bool {
        self.h265_capable
    }

    fn read_frame(
        &self,
        codec: VideoCodec,
        width: u16,
        height: u16,
        bitrate_kbps: u16,
        fps: u16,
    ) -> Result<Option<EncodedFrame>> {
        let guard = self.syms.lock();
        let Some(syms) = guard.as_ref() else {
            return Ok(None);
        };
        let eff_codec = if codec == VideoCodec::H265 && !self.h265_capable {
            VideoCodec::H264
        } else {
            codec
        };
        let mut frame = KvmvFrame::default();
        let q = bitrate_kbps.clamp(500, 10000);
        let f = fps.clamp(1, 60);
        let rc = unsafe {
            (syms.read_img)(width, height, Self::codec_type(eff_codec), q, f, &mut frame)
        };
        match rc {
            3 | 4 | 6 | 7 => {
                if frame.data.is_null() || frame.size == 0 {
                    unsafe { (syms.release_frame)(&mut frame) };
                    return Ok(None);
                }
                let bytes = unsafe {
                    std::slice::from_raw_parts(frame.data, frame.size as usize).to_vec()
                };
                let ts = frame.timestamp;
                unsafe { (syms.release_frame)(&mut frame) };
                let is_idr = rc == 3 || rc == 6;
                Ok(Some(EncodedFrame {
                    data: bytes,
                    timestamp_us: ts,
                    is_idr,
                    codec: eff_codec,
                }))
            }
            -1 | -4 | -5 => Ok(None), // no frame / reconfiguring / busy
            other => {
                tracing::debug!("kvmv_read_img returned {other}");
                Ok(None)
            }
        }
    }

    fn stop_stream(&self, codec: VideoCodec) {
        if let Some(syms) = self.syms.lock().as_ref() {
            unsafe { (syms.stop_stream)(Self::codec_type(codec)) };
        }
    }

    fn request_idr(&self, codec: VideoCodec) {
        if let Some(syms) = self.syms.lock().as_ref() {
            if let Some(f) = syms.request_idr {
                unsafe { f(Self::codec_type(codec)) };
            }
        }
    }

    fn set_gop(&self, gop: u8) {
        if let Some(syms) = self.syms.lock().as_ref() {
            unsafe { (syms.set_gop)(gop) };
        }
    }

    fn hdmi_status(&self) -> HdmiStatus {
        if let Ok(raw) = fs::read_to_string("/proc/lontium/status") {
            let st = Self::parse_lontium_status(&raw);
            return st;
        }
        let active = self
            .syms
            .lock()
            .as_ref()
            .map(|s| unsafe { (s.hdmi_signal_active)() != 0 })
            .unwrap_or(false);
        HdmiStatus {
            active,
            signal: if active { "valid" } else { "absent" }.to_string(),
            ..Default::default()
        }
    }

    fn reset_hdmi(&self) -> Result<()> {
        if let Some(syms) = self.syms.lock().as_ref() {
            unsafe {
                (syms.hdmi_control)(0);
                std::thread::sleep(std::time::Duration::from_millis(300));
                (syms.hdmi_control)(1);
            }
        }
        Ok(())
    }

    fn shutdown(&self) {
        if let Some(syms) = self.syms.lock().take() {
            unsafe {
                (syms.stop_stream)(2);
                (syms.stop_stream)(1);
                (syms.deinit)();
            }
        }
    }
}
