use crate::config::{AppConfig, StateStore};
use crate::hal::{Hal, PowerAction, VideoCodec};
use crate::moonlight::pairing::PairingManager;
use crate::moonlight::session::SessionCoordinator;
use anyhow::Result;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const INDEX_HTML: &str = include_str!("../web/index.html");

pub struct WebContext {
    pub store: Arc<StateStore>,
    pub hal: Arc<Hal>,
    pub pairing: Arc<PairingManager>,
    pub sessions: Arc<SessionCoordinator>,
}

#[derive(Serialize)]
struct StatusResponse {
    hostname: String,
    supports_h265: bool,
    hdmi: crate::hal::HdmiStatus,
    power: crate::hal::PowerLedStatus,
    stream: crate::moonlight::session::StreamStats,
    mem_used_mb: u64,
    mem_total_mb: u64,
    load_avg: String,
}

#[derive(Deserialize)]
struct PinReq {
    id: Option<String>,
    pin: String,
    name: Option<String>,
}

#[derive(Deserialize)]
struct CancelReq {
    id: String,
}

#[derive(Deserialize)]
struct ActionReq {
    action: String,
}

pub async fn run_web_server(ctx: Arc<WebContext>, port: u16) -> Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", port)).await?;
    tracing::info!("NanoKVM Moonlight Web UI listening on http://0.0.0.0:{port}");
    loop {
        let (stream, _peer) = listener.accept().await?;
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _ = handle_conn(stream, ctx).await;
        });
    }
}

async fn handle_conn(mut stream: TcpStream, ctx: Arc<WebContext>) -> Result<()> {
    let mut buf = vec![0u8; 8192];
    let mut filled = 0usize;
    let hdr_end = loop {
        let n = stream.read(&mut buf[filled..]).await?;
        if n == 0 {
            return Ok(());
        }
        filled += n;
        if let Some(pos) = buf[..filled].windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if filled >= buf.len() {
            buf.resize(buf.len() * 2, 0);
            if buf.len() > 65536 {
                return Ok(());
            }
        }
    };

    let head = std::str::from_utf8(&buf[..hdr_end]).unwrap_or("").to_string();
    let mut content_len = 0usize;
    let mut auth_header = None;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => content_len = v.trim().parse().unwrap_or(0),
                "authorization" => auth_header = Some(v.trim().to_string()),
                _ => {}
            }
        }
    }
    let body_start = hdr_end + 4;
    let need = body_start + content_len.min(65536);
    if buf.len() < need {
        buf.resize(need, 0);
    }
    while filled < need {
        let n = stream.read(&mut buf[filled..need]).await?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    let body = &buf[body_start..filled.min(need)];

    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split_once('?').map(|(p, _)| p).unwrap_or(raw_target);

    // Optional HTTP Basic auth when web_password is set (any username accepted)
    let required_pass = ctx.store.config.read().web_password.clone();
    if !required_pass.is_empty() && !check_basic_auth(auth_header.as_deref(), &required_pass) {
        let resp = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"NanoKVM Moonlight\"\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized";
        stream.write_all(resp.as_bytes()).await?;
        return Ok(());
    }

    let (status, content_type, out) = dispatch_web(&ctx, method, path, body);
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        out.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    stream.write_all(&out).await?;
    stream.flush().await?;
    Ok(())
}

fn check_basic_auth(header: Option<&str>, expected_pass: &str) -> bool {
    let Some(h) = header else { return false };
    let Some(b64) = h.strip_prefix("Basic ") else {
        return false;
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
        return false;
    };
    let Ok(s) = std::str::from_utf8(&decoded) else {
        return false;
    };
    let pass = s.split_once(':').map(|(_, p)| p).unwrap_or(s);
    pass == expected_pass
}

pub fn dispatch_web(
    ctx: &WebContext,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, &'static str, Vec<u8>) {
    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => (
            200,
            "text/html; charset=utf-8",
            INDEX_HTML.as_bytes().to_vec(),
        ),
        ("GET", "/api/status") => {
            let (used, total) = read_mem_mb();
            let resp = StatusResponse {
                hostname: ctx.store.config.read().hostname.clone(),
                supports_h265: ctx.hal.video.supports_h265(),
                hdmi: ctx.hal.video.hdmi_status(),
                power: ctx.hal.gpio.status(),
                stream: ctx.sessions.stats(),
                mem_used_mb: used,
                mem_total_mb: total,
                load_avg: read_load_avg(),
            };
            json_ok(&resp)
        }
        ("GET", "/api/pairing/pending") => json_ok(&ctx.pairing.pending()),
        ("POST", "/api/pairing/pin") => {
            let Ok(req) = serde_json::from_slice::<PinReq>(body) else {
                return json_err(400, "invalid JSON");
            };
            let ok = ctx
                .pairing
                .submit_pin(req.id.as_deref(), &req.pin, req.name.as_deref());
            if ok {
                json_ok(&serde_json::json!({ "ok": true }))
            } else {
                json_err(400, "no matching pending pairing request or invalid 4-digit PIN")
            }
        }
        ("POST", "/api/pairing/cancel") => {
            let Ok(req) = serde_json::from_slice::<CancelReq>(body) else {
                return json_err(400, "invalid JSON");
            };
            let ok = ctx.pairing.cancel_pending(&req.id);
            json_ok(&serde_json::json!({ "ok": ok }))
        }
        ("GET", "/api/clients") => {
            let clients: Vec<_> = ctx
                .store
                .clients
                .read()
                .iter()
                .map(|c| {
                    serde_json::json!({
                        "id": c.id,
                        "name": c.name,
                        "fingerprint": c.fingerprint,
                        "paired_at_unix": c.paired_at_unix
                    })
                })
                .collect();
            json_ok(&clients)
        }
        ("DELETE", p) if p.starts_with("/api/clients/") => {
            let id = &p["/api/clients/".len()..];
            let ok = ctx.store.remove_client(id).unwrap_or(false);
            json_ok(&serde_json::json!({ "ok": ok }))
        }
        ("GET", "/api/config") => {
            let cfg = ctx.store.config.read().clone();
            json_ok(&cfg)
        }
        ("POST", "/api/config") => {
            let Ok(new_cfg) = serde_json::from_slice::<AppConfig>(body) else {
                return json_err(400, "invalid config JSON");
            };
            match ctx.store.save_config(new_cfg) {
                Ok(saved) => json_ok(&saved),
                Err(e) => json_err(500, &e.to_string()),
            }
        }
        ("POST", "/api/power") => {
            let Ok(req) = serde_json::from_slice::<ActionReq>(body) else {
                return json_err(400, "invalid JSON");
            };
            let action = match req.action.as_str() {
                "power_short" => PowerAction::PowerShort,
                "power_long" => PowerAction::PowerLong,
                "reset" => PowerAction::Reset,
                _ => return json_err(400, "unknown power action"),
            };
            let gpio = ctx.hal.gpio.clone();
            // Run pulse in background so 5s force-off doesn't block HTTP response
            std::thread::spawn(move || {
                if let Err(e) = gpio.trigger(action) {
                    tracing::error!("GPIO power action failed: {e}");
                }
            });
            json_ok(&serde_json::json!({ "ok": true }))
        }
        ("POST", "/api/actions") => {
            let Ok(req) = serde_json::from_slice::<ActionReq>(body) else {
                return json_err(400, "invalid JSON");
            };
            match req.action.as_str() {
                "force_idr" => {
                    let codec = ctx
                        .sessions
                        .active()
                        .map(|s| s.codec)
                        .unwrap_or(VideoCodec::H264);
                    ctx.hal.video.request_idr(codec);
                    ctx.sessions.request_idr();
                    json_ok(&serde_json::json!({ "ok": true }))
                }
                "reset_hdmi" => match ctx.hal.video.reset_hdmi() {
                    Ok(_) => json_ok(&serde_json::json!({ "ok": true })),
                    Err(e) => json_err(500, &e.to_string()),
                },
                "release_hid" => match ctx.hal.hid.release_all() {
                    Ok(_) => json_ok(&serde_json::json!({ "ok": true })),
                    Err(e) => json_err(500, &e.to_string()),
                },
                _ => json_err(400, "unknown action"),
            }
        }
        _ => json_err(404, "not found"),
    }
}

fn json_ok<T: Serialize>(v: &T) -> (u16, &'static str, Vec<u8>) {
    (
        200,
        "application/json",
        serde_json::to_vec(v).unwrap_or_else(|_| b"{}".to_vec()),
    )
}

fn json_err(code: u16, msg: &str) -> (u16, &'static str, Vec<u8>) {
    (
        code,
        "application/json",
        serde_json::to_vec(&serde_json::json!({ "error": msg })).unwrap_or_default(),
    )
}

fn read_mem_mb() -> (u64, u64) {
    let Ok(raw) = std::fs::read_to_string("/proc/meminfo") else {
        return (0, 0);
    };
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    let used = total_kb.saturating_sub(avail_kb) / 1024;
    (used, total_kb / 1024)
}

fn read_load_avg() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .map(|s| s.split_whitespace().take(3).collect::<Vec<_>>().join(" "))
        .unwrap_or_else(|| "—".to_string())
}
