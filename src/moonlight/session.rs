use crate::hal::VideoCodec;
use parking_lot::Mutex;
use serde::Serialize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Notify;

#[derive(Debug, Clone)]
pub struct LaunchSession {
    pub id: u64,
    pub app_id: u32,
    pub rikey: [u8; 16],
    pub rikey_id: u32,
    pub av_ping_payload: [u8; 16],
    pub av_ping_payload_hex: String,
    pub control_connect_data: u32,
    pub width: u16,
    pub height: u16,
    pub fps: u16,
    pub bitrate_kbps: u32,
    pub packet_size: u16,
    pub codec: VideoCodec,
    pub fec_percentage: u8,
    pub min_required_fec_packets: u8,
    pub control_encrypted_v2: bool,
    pub audio_encrypted: bool,
    pub client_name: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct StreamStats {
    pub active: bool,
    pub client_name: String,
    pub codec: String,
    pub width: u16,
    pub height: u16,
    pub fps: u16,
    pub bitrate_kbps: u32,
    pub frames_sent: u64,
    pub packets_sent: u64,
    pub fec_packets_sent: u64,
    pub idr_requests: u64,
    pub control_connected: bool,
}

pub struct SessionCoordinator {
    pending: Mutex<Option<Arc<LaunchSession>>>,
    active: Mutex<Option<Arc<LaunchSession>>>,
    next_id: AtomicU64,
    pub stop_flag: AtomicBool,
    pub idr_notify: Notify,
    pub frames_sent: AtomicU64,
    pub packets_sent: AtomicU64,
    pub fec_packets_sent: AtomicU64,
    pub idr_requests: AtomicU64,
    pub control_connected: AtomicBool,
    pub start_notify: Notify,
}

impl SessionCoordinator {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            pending: Mutex::new(None),
            active: Mutex::new(None),
            next_id: AtomicU64::new(1),
            stop_flag: AtomicBool::new(false),
            idr_notify: Notify::new(),
            frames_sent: AtomicU64::new(0),
            packets_sent: AtomicU64::new(0),
            fec_packets_sent: AtomicU64::new(0),
            idr_requests: AtomicU64::new(0),
            control_connected: AtomicBool::new(false),
            start_notify: Notify::new(),
        })
    }

    pub fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn set_pending(&self, sess: Arc<LaunchSession>) {
        *self.pending.lock() = Some(sess);
    }

    pub fn take_pending(&self) -> Option<Arc<LaunchSession>> {
        self.pending.lock().take()
    }

    pub fn pending(&self) -> Option<Arc<LaunchSession>> {
        self.pending.lock().clone()
    }

    pub fn set_active(&self, sess: Arc<LaunchSession>) {
        self.stop_flag.store(false, Ordering::Release);
        self.frames_sent.store(0, Ordering::Relaxed);
        self.packets_sent.store(0, Ordering::Relaxed);
        self.fec_packets_sent.store(0, Ordering::Relaxed);
        self.idr_requests.store(0, Ordering::Relaxed);
        self.control_connected.store(false, Ordering::Relaxed);
        *self.active.lock() = Some(sess);
        self.start_notify.notify_waiters();
    }

    pub fn active(&self) -> Option<Arc<LaunchSession>> {
        self.active.lock().clone()
    }

    pub fn current_app_id(&self) -> u32 {
        self.active
            .lock()
            .as_ref()
            .map(|s| s.app_id)
            .or_else(|| self.pending.lock().as_ref().map(|s| s.app_id))
            .unwrap_or(0)
    }

    pub fn stop_active(&self) {
        self.stop_flag.store(true, Ordering::Release);
        self.control_connected.store(false, Ordering::Release);
        *self.active.lock() = None;
        *self.pending.lock() = None;
    }

    pub fn request_idr(&self) {
        self.idr_requests.fetch_add(1, Ordering::Relaxed);
        self.idr_notify.notify_one();
    }

    pub fn stats(&self) -> StreamStats {
        match self.active.lock().as_ref() {
            Some(s) => StreamStats {
                active: true,
                client_name: s.client_name.clone(),
                codec: match s.codec {
                    VideoCodec::H264 => "h264".to_string(),
                    VideoCodec::H265 => "hevc".to_string(),
                },
                width: s.width,
                height: s.height,
                fps: s.fps,
                bitrate_kbps: s.bitrate_kbps,
                frames_sent: self.frames_sent.load(Ordering::Relaxed),
                packets_sent: self.packets_sent.load(Ordering::Relaxed),
                fec_packets_sent: self.fec_packets_sent.load(Ordering::Relaxed),
                idr_requests: self.idr_requests.load(Ordering::Relaxed),
                control_connected: self.control_connected.load(Ordering::Relaxed),
            },
            None => StreamStats::default(),
        }
    }
}
