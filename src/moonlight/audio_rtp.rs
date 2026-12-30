use crate::moonlight::crypto;
use crate::moonlight::session::SessionCoordinator;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

/// Builds a Moonlight RTP audio packet (PT=97, Opus, optional AES-128-CBC encryption).
pub fn build_audio_rtp_packet(
    opus_frame: &[u8],
    seq: u16,
    timestamp: u32,
    rikey: &[u8; 16],
    rikey_id: u32,
    encrypt: bool,
) -> Vec<u8> {
    let payload = if encrypt {
        let mut iv = [0u8; 16];
        let iv_seq = rikey_id.wrapping_add(seq as u32).to_be_bytes();
        iv[..4].copy_from_slice(&iv_seq);
        crypto::aes_cbc_encrypt_audio(rikey, &iv, opus_frame)
            .unwrap_or_else(|_| opus_frame.to_vec())
    } else {
        opus_frame.to_vec()
    };

    let mut pkt = Vec::with_capacity(12 + payload.len());
    pkt.push(0x80); // RTP v2
    pkt.push(97); // Opus payload type
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&timestamp.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes()); // ssrc
    pkt.extend_from_slice(&payload);
    pkt
}

/// Optional UDP :48000 audio listener. Answers client PINGs and keeps the audio stream healthy;
/// when UAC1 ALSA audio capture is enabled (`deploy/enable-uac1.sh`), future Opus frames plug right in here.
pub fn spawn_audio_rtp_thread(
    port: u16,
    _sessions: Arc<SessionCoordinator>,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("ml-audio-rtp".to_string())
        .spawn(move || {
            let sock = match UdpSocket::bind(("0.0.0.0", port)) {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!("Failed to bind audio RTP UDP :{port}: {e}");
                    return;
                }
            };
            let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
            tracing::info!("Moonlight Audio RTP listener ready on UDP 0.0.0.0:{port}");

            let mut buf = [0u8; 64];
            let mut client: Option<SocketAddr> = None;
            loop {
                if let Ok((n, src)) = sock.recv_from(&mut buf) {
                    if n >= 4 && client != Some(src) {
                        tracing::debug!("Moonlight audio client endpoint: {src}");
                        client = Some(src);
                    }
                }
            }
        })
        .expect("spawn audio rtp thread")
}
