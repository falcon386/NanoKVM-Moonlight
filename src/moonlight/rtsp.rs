use crate::config::StateStore;
use crate::hal::{Hal, VideoCodec};
use crate::moonlight::nvhttp::SCM_HEVC;
use crate::moonlight::session::SessionCoordinator;
use anyhow::Result;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub struct RtspContext {
    pub store: Arc<StateStore>,
    pub hal: Arc<Hal>,
    pub sessions: Arc<SessionCoordinator>,
}

const SS_ENC_CONTROL_V2: u32 = 0x01;
const SS_ENC_AUDIO: u32 = 0x04;

pub async fn run_rtsp_server(ctx: Arc<RtspContext>, port: u16) -> Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", port)).await?;
    tracing::info!("Moonlight RTSP server listening on 0.0.0.0:{port}");
    loop {
        let (stream, peer) = listener.accept().await?;
        let ctx = ctx.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_rtsp_conn(stream, ctx).await {
                tracing::debug!("RTSP connection from {peer} closed: {e}");
            }
        });
    }
}

async fn handle_rtsp_conn(mut stream: TcpStream, ctx: Arc<RtspContext>) -> Result<()> {
    let Some(pending) = ctx.sessions.pending() else {
        tracing::debug!("RTSP connection with no pending launch session");
        return Ok(());
    };
    let mut sess = (*pending).clone();
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let mut announced = false;

    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);

        while let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_str = std::str::from_utf8(&buf[..hdr_end]).unwrap_or("").to_string();
            let mut content_len = 0usize;
            let mut cseq = 1u32;
            for line in head_str.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    match k.trim().to_ascii_lowercase().as_str() {
                        "content-length" => content_len = v.trim().parse().unwrap_or(0),
                        "cseq" => cseq = v.trim().parse().unwrap_or(1),
                        _ => {}
                    }
                }
            }
            let total_len = hdr_end + 4 + content_len;
            if buf.len() < total_len {
                break; // wait for rest of body
            }
            let body = String::from_utf8_lossy(&buf[hdr_end + 4..total_len]).to_string();
            buf.drain(..total_len);

            let first_line = head_str.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");

            let resp = process_rtsp_message(method, target, cseq, &body, &mut sess, &ctx, &mut announced);
            stream.write_all(resp.as_bytes()).await?;
            stream.flush().await?;
        }
    }
    Ok(())
}

pub fn process_rtsp_message(
    method: &str,
    target: &str,
    cseq: u32,
    body: &str,
    sess: &mut crate::moonlight::session::LaunchSession,
    ctx: &RtspContext,
    announced: &mut bool,
) -> String {
    let cfg = ctx.store.config.read().clone();
    let hevc_avail = ctx.hal.video.supports_h265()
        && cfg.codec != crate::config::CodecPreference::H264;

    match method {
        "OPTIONS" => format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n"),
        "DESCRIBE" => {
            let mut sdp = String::new();
            // Leave video unencrypted for minimal CPU load on SG2002 (LAN/WireGuard/Tailscale network)
            let enc_supported = SS_ENC_CONTROL_V2 | SS_ENC_AUDIO;
            let enc_requested = SS_ENC_CONTROL_V2;
            sdp.push_str("a=x-ss-general.featureFlags:3\r\n");
            sdp.push_str(&format!("a=x-ss-general.encryptionSupported:{enc_supported}\r\n"));
            sdp.push_str(&format!("a=x-ss-general.encryptionRequested:{enc_requested}\r\n"));
            if hevc_avail {
                sdp.push_str("sprop-parameter-sets=AAAAAU\r\n");
            }
            // Stereo Opus config
            sdp.push_str("a=fmtp:97 surround-params=21101\r\n");
            format!(
                "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
                sdp.len()
            )
        }
        "SETUP" => {
            let (port, extra_hdr) = if target.contains("audio") {
                (
                    cfg.audio_port,
                    format!("X-SS-Ping-Payload: {}\r\n", sess.av_ping_payload_hex),
                )
            } else if target.contains("video") {
                (
                    cfg.video_port,
                    format!("X-SS-Ping-Payload: {}\r\n", sess.av_ping_payload_hex),
                )
            } else if target.contains("control") {
                (
                    cfg.control_port,
                    format!("X-SS-Connect-Data: {}\r\n", sess.control_connect_data),
                )
            } else {
                return format!("RTSP/1.0 404 Not Found\r\nCSeq: {cseq}\r\n\r\n");
            };
            format!(
                "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nSession: DEADBEEFCAFE;timeout = 90\r\nTransport: server_port={port}\r\n{extra_hdr}\r\n"
            )
        }
        "ANNOUNCE" => {
            let sdp = parse_sdp_attrs(body);
            if let Some(w) = sdp.get("x-nv-video[0].clientViewportWd").and_then(|v| v.parse().ok()) {
                sess.width = w;
            }
            if let Some(h) = sdp.get("x-nv-video[0].clientViewportHt").and_then(|v| v.parse().ok()) {
                sess.height = h;
            }
            if let Some(f) = sdp.get("x-nv-video[0].maxFPS").and_then(|v| v.parse::<u16>().ok()) {
                sess.fps = f.min(cfg.max_fps).max(1);
            }
            if let Some(br) = sdp
                .get("x-ml-video.configuredBitrateKbps")
                .or_else(|| sdp.get("x-nv-video[0].initialBitrateKbps"))
                .and_then(|v| v.parse::<u32>().ok())
            {
                sess.bitrate_kbps = br.min(cfg.max_bitrate_kbps).clamp(500, 10000);
            }
            if let Some(ps) = sdp.get("x-nv-video[0].packetSize").and_then(|v| v.parse::<u16>().ok()) {
                // Keep within MTU and 16-byte aligned for FEC/encryption compatibility
                sess.packet_size = (ps.clamp(512, 1392) / 16) * 16;
            }
            if let Some(fmt) = sdp.get("x-nv-video[0].videoEncoderSlicesPerFrame") {
                let _ = fmt;
            }
            if let Some(mode) = sdp.get("x-nv-video[0].clientRefreshRateX100") {
                let _ = mode;
            }
            if let Some(vfmt) = sdp
                .get("x-nv-vqos[0].bitStreamFormat")
                .or_else(|| sdp.get("x-ss-video[0].bitStreamFormat"))
                .and_then(|v| v.parse::<u32>().ok())
            {
                sess.codec = if (vfmt == 1 || (vfmt & SCM_HEVC) != 0) && hevc_avail {
                    VideoCodec::H265
                } else {
                    VideoCodec::H264
                };
            }
            if let Some(min_fec) = sdp
                .get("x-nv-vqos[0].fec.minRequiredFecPackets")
                .and_then(|v| v.parse::<u8>().ok())
            {
                sess.min_required_fec_packets = min_fec;
            }
            if let Some(enc) = sdp
                .get("x-ss-general.encryptionEnabled")
                .and_then(|v| v.parse::<u32>().ok())
            {
                sess.control_encrypted_v2 = (enc & SS_ENC_CONTROL_V2) != 0;
                sess.audio_encrypted = (enc & SS_ENC_AUDIO) != 0;
            }
            *announced = true;
            tracing::info!(
                "RTSP ANNOUNCE: {}x{} @ {}fps, {} kbps, codec={:?}, packet_size={}, fec={}%",
                sess.width,
                sess.height,
                sess.fps,
                sess.bitrate_kbps,
                sess.codec,
                sess.packet_size,
                sess.fec_percentage
            );
            format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n")
        }
        "PLAY" => {
            if *announced {
                ctx.sessions.take_pending();
                ctx.sessions.set_active(Arc::new(sess.clone()));
            }
            format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\n\r\n")
        }
        _ => format!("RTSP/1.0 404 Not Found\r\nCSeq: {cseq}\r\n\r\n"),
    }
}

pub fn parse_sdp_attrs(body: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in body.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("a=") else {
            continue;
        };
        if let Some((k, v)) = rest.split_once(':') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    map
}
