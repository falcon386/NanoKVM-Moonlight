use crate::hal::HidSink;
use crate::moonlight::crypto;
use crate::moonlight::session::SessionCoordinator;
use std::ffi::c_void;
use std::sync::atomic::Ordering;
use std::sync::Arc;

#[repr(C)]
struct MlEnetEvent {
    event_type: i32,
    channel_id: u8,
    data: u32,
    packet_data: *const u8,
    packet_len: usize,
    peer: *mut c_void,
    packet: *mut c_void,
}

extern "C" {
    fn ml_enet_init() -> i32;
    fn ml_enet_deinit();
    fn ml_enet_server_create(port: u16) -> *mut c_void;
    fn ml_enet_host_destroy(host: *mut c_void);
    fn ml_enet_service(host: *mut c_void, timeout_ms: u32, out: *mut MlEnetEvent) -> i32;
    fn ml_enet_packet_destroy(pkt: *mut c_void);
    fn ml_enet_send(
        host: *mut c_void,
        peer: *mut c_void,
        channel: u8,
        data: *const u8,
        len: usize,
        reliable: i32,
    ) -> i32;
}

// Moonlight ENet packet types (LE u16)
pub const PTYPE_TERMINATION: u16 = 0x0109;
pub const PTYPE_PERIODIC_PING: u16 = 0x0200;
pub const PTYPE_INPUT_DATA: u16 = 0x0206;
pub const PTYPE_REQUEST_IDR_FRAME: u16 = 0x0302;
pub const PTYPE_START_B: u16 = 0x0307;

// Moonlight input packet magic values (LE u32)
pub const KEY_DOWN_EVENT_MAGIC: u32 = 0x0000_0003;
pub const KEY_UP_EVENT_MAGIC: u32 = 0x0000_0004;
pub const MOUSE_MOVE_ABS_MAGIC: u32 = 0x0000_0005;
pub const MOUSE_MOVE_REL_MAGIC: u32 = 0x0000_0007;
pub const MOUSE_BUTTON_DOWN_EVENT_MAGIC: u32 = 0x0000_0008;
pub const MOUSE_BUTTON_UP_EVENT_MAGIC: u32 = 0x0000_0009;
pub const SCROLL_MAGIC: u32 = 0x0000_000A;
pub const UTF8_TEXT_EVENT_MAGIC: u32 = 0x0000_0017;
pub const SS_HSCROLL_MAGIC: u32 = 0x5500_0001;

/// Parse and dispatch a single Moonlight input packet (starts with `[size:u32be][magic:u32le]`).
pub fn dispatch_input_packet(payload: &[u8], hid: &dyn HidSink) -> bool {
    if payload.len() < 8 {
        return false;
    }
    let _size = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let magic = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let body = &payload[8..];

    match magic {
        KEY_DOWN_EVENT_MAGIC | KEY_UP_EVENT_MAGIC => {
            // NV_KEYBOARD_PACKET body: [flags:u8][keyCode:i16le][modifiers:u8][zero2:i16le]
            if body.len() < 4 {
                return false;
            }
            let key_code = i16::from_le_bytes([body[1], body[2]]) as u16;
            let modifiers = body[3];
            let down = magic == KEY_DOWN_EVENT_MAGIC;
            let _ = hid.key_event(key_code, modifiers, down);
            true
        }
        MOUSE_MOVE_REL_MAGIC => {
            // NV_REL_MOUSE_MOVE_PACKET body: [deltaX:i16be][deltaY:i16be]
            if body.len() < 4 {
                return false;
            }
            let dx = i16::from_be_bytes([body[0], body[1]]);
            let dy = i16::from_be_bytes([body[2], body[3]]);
            let _ = hid.mouse_move_rel(dx, dy);
            true
        }
        MOUSE_MOVE_ABS_MAGIC => {
            // NV_ABS_MOUSE_MOVE_PACKET body: [x:i16be][y:i16be][unused:i16be][width:i16be][height:i16be]
            if body.len() < 10 {
                return false;
            }
            let x = i16::from_be_bytes([body[0], body[1]]);
            let y = i16::from_be_bytes([body[2], body[3]]);
            let w = i16::from_be_bytes([body[6], body[7]]);
            let h = i16::from_be_bytes([body[8], body[9]]);
            let _ = hid.mouse_move_abs(x, y, w, h);
            true
        }
        MOUSE_BUTTON_DOWN_EVENT_MAGIC | MOUSE_BUTTON_UP_EVENT_MAGIC => {
            if body.is_empty() {
                return false;
            }
            let down = magic == MOUSE_BUTTON_DOWN_EVENT_MAGIC;
            let _ = hid.mouse_button(body[0], down);
            true
        }
        SCROLL_MAGIC => {
            // NV_SCROLL_PACKET body: [scrollAmt1:i16be][scrollAmt2:i16be][zero3:i16be]
            if body.len() < 4 {
                return false;
            }
            let amt = i16::from_be_bytes([body[0], body[1]]);
            let _ = hid.mouse_scroll(amt, 0);
            true
        }
        SS_HSCROLL_MAGIC => {
            if body.len() < 2 {
                return false;
            }
            let amt = i16::from_be_bytes([body[0], body[1]]);
            let _ = hid.mouse_scroll(0, amt);
            true
        }
        UTF8_TEXT_EVENT_MAGIC => {
            let text_bytes = &body[..body.len().min(32)];
            let end = text_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(text_bytes.len());
            if let Ok(s) = std::str::from_utf8(&text_bytes[..end]) {
                let _ = hid.type_text(s);
            }
            true
        }
        _ => false,
    }
}

/// Parse a decrypted V2 control message `[type:u16le][payload_len:u16le][payload...]`
/// and handle it. Returns `Some(true)` if client sent termination.
pub fn handle_control_message_v2(
    plaintext: &[u8],
    sessions: &SessionCoordinator,
    hid: &dyn HidSink,
) -> Option<bool> {
    if plaintext.len() < 4 {
        return None;
    }
    let ptype = u16::from_le_bytes([plaintext[0], plaintext[1]]);
    let plen = u16::from_le_bytes([plaintext[2], plaintext[3]]) as usize;
    let payload = if plaintext.len() >= 4 + plen {
        &plaintext[4..4 + plen]
    } else {
        &plaintext[4..]
    };

    match ptype {
        PTYPE_START_B => {
            tracing::debug!("ENet control: START_B received");
            sessions.request_idr();
            Some(false)
        }
        PTYPE_PERIODIC_PING => Some(false),
        PTYPE_REQUEST_IDR_FRAME => {
            tracing::debug!("ENet control: IDR requested by client");
            sessions.request_idr();
            Some(false)
        }
        PTYPE_INPUT_DATA => {
            dispatch_input_packet(payload, hid);
            Some(false)
        }
        PTYPE_TERMINATION => {
            tracing::info!("ENet control: termination received");
            let _ = hid.release_all();
            sessions.stop_active();
            Some(true)
        }
        _ => Some(false),
    }
}

pub fn spawn_enet_control_thread(
    port: u16,
    sessions: Arc<SessionCoordinator>,
    hid: Arc<dyn HidSink>,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("ml-enet-ctrl".to_string())
        .spawn(move || unsafe {
            if ml_enet_init() != 0 {
                tracing::error!("ENet init failed");
                return;
            }
            let host = ml_enet_server_create(port);
            if host.is_null() {
                tracing::error!("Failed to create ENet server on UDP :{port}");
                ml_enet_deinit();
                return;
            }
            tracing::info!("Moonlight ENet control server listening on UDP 0.0.0.0:{port}");

            let mut ev = MlEnetEvent {
                event_type: 0,
                channel_id: 0,
                data: 0,
                packet_data: std::ptr::null(),
                packet_len: 0,
                peer: std::ptr::null_mut(),
                packet: std::ptr::null_mut(),
            };
            let mut host_seq: u32;

            loop {
                let rc = ml_enet_service(host, 20, &mut ev);
                if rc <= 0 {
                    continue;
                }
                match ev.event_type {
                    1 => {
                        tracing::info!("Moonlight ENet client connected (data={})", ev.data);
                        sessions.control_connected.store(true, Ordering::Release);
                        host_seq = 0;
                        // Reply with START_B acknowledgement if session key is ready
                        if let Some(sess) = sessions.active() {
                            let start_b = [0x07u8, 0x03, 0x00, 0x00]; // PTYPE_START_B, len 0
                            if sess.control_encrypted_v2 {
                                host_seq = host_seq.wrapping_add(1);
                                if let Ok(enc) =
                                    crypto::encrypt_control_v2(&sess.rikey, host_seq, &start_b)
                                {
                                    ml_enet_send(host, ev.peer, 0, enc.as_ptr(), enc.len(), 1);
                                }
                            } else {
                                ml_enet_send(
                                    host,
                                    ev.peer,
                                    0,
                                    start_b.as_ptr(),
                                    start_b.len(),
                                    1,
                                );
                            }
                        }
                    }
                    2 => {
                        tracing::info!("Moonlight ENet client disconnected");
                        sessions.control_connected.store(false, Ordering::Release);
                        let _ = hid.release_all();
                        sessions.stop_active();
                    }
                    3 => {
                        if !ev.packet_data.is_null() && ev.packet_len > 0 {
                            let slice = std::slice::from_raw_parts(ev.packet_data, ev.packet_len);
                            if let Some(sess) = sessions.active() {
                                let hdr_type = if slice.len() >= 2 {
                                    u16::from_le_bytes([slice[0], slice[1]])
                                } else {
                                    0
                                };
                                if hdr_type == 0x0001 {
                                    if let Ok((_seq, pt)) =
                                        crypto::decrypt_control_v2(&sess.rikey, slice)
                                    {
                                        handle_control_message_v2(&pt, &sessions, hid.as_ref());
                                    }
                                } else {
                                    handle_control_message_v2(slice, &sessions, hid.as_ref());
                                }
                            }
                        }
                        if !ev.packet.is_null() {
                            ml_enet_packet_destroy(ev.packet);
                        }
                    }
                    _ => {}
                }
            }
        })
        .expect("spawn enet thread")
}
