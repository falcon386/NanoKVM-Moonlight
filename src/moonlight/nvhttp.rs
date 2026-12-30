use crate::config::{CodecPreference, StateStore};
use crate::hal::{Hal, VideoCodec};
use crate::moonlight::pairing::PairingManager;
use crate::moonlight::session::{LaunchSession, SessionCoordinator};
use anyhow::{anyhow, Result};
use rand::RngCore;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

// Sunshine/GameStream codec mode flags
pub const SCM_H264: u32 = 0x00000001;
pub const SCM_HEVC: u32 = 0x00000100;

/// Custom mTLS verifier that accepts any syntactically valid client certificate during TLS handshake.
/// Authorization (paired vs unpaired -> HTTP 401) is enforced at the HTTP layer so unpaired clients
/// can still receive proper GameStream XML responses.
#[derive(Debug)]
struct AcceptAnyClientCert;

impl ClientCertVerifier for AcceptAnyClientCert {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
        ]
    }

    fn client_auth_mandatory(&self) -> bool {
        // Require optional so HTTP/pairchallenge can probe without failing TLS immediately
        false
    }
}

pub fn build_tls_acceptor(store: &StateStore) -> Result<TlsAcceptor> {
    let cert_der = CertificateDer::from(store.identity.cert_der.clone());
    let key_der = PrivateKeyDer::try_from(store.identity.key_der.clone())
        .map_err(|e| anyhow!("invalid server private key DER: {e}"))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("rustls protocol versions: {e}"))?
        .with_client_cert_verifier(Arc::new(AcceptAnyClientCert))
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| anyhow!("build rustls ServerConfig: {e}"))?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

pub struct NvHttpContext {
    pub store: Arc<StateStore>,
    pub hal: Arc<Hal>,
    pub pairing: Arc<PairingManager>,
    pub sessions: Arc<SessionCoordinator>,
}

impl NvHttpContext {
    pub fn codec_mode_support(&self) -> u32 {
        let cfg = self.store.config.read();
        let hw_hevc = self.hal.video.supports_h265();
        match cfg.codec {
            CodecPreference::H264 => SCM_H264,
            CodecPreference::Hevc | CodecPreference::Auto => {
                if hw_hevc {
                    SCM_H264 | SCM_HEVC
                } else {
                    SCM_H264
                }
            }
        }
    }

    pub fn hevc_enabled(&self) -> bool {
        (self.codec_mode_support() & SCM_HEVC) != 0
    }

    pub async fn handle_request(
        &self,
        path: &str,
        params: &HashMap<String, String>,
        is_https: bool,
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
        peer_cert_der: Option<&[u8]>,
    ) -> (u16, &'static str, Vec<u8>) {
        let authorized_client = if is_https {
            peer_cert_der.and_then(|der| self.store.is_cert_authorized(der))
        } else {
            None
        };

        // HTTPS endpoints (except /pair and /unpair) require a paired client certificate.
        if is_https && path != "/pair" && authorized_client.is_none() {
            let xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"401\" status_message=\"Unauthorized client certificate\"/>";
            return (401, "application/xml", xml.as_bytes().to_vec());
        }

        match path {
            "/serverinfo" => {
                let cfg = self.store.config.read().clone();
                let pair_status = if is_https && authorized_client.is_some() {
                    1
                } else {
                    0
                };
                let current_game = self.sessions.current_app_id();
                let state = if current_game > 0 {
                    "SUNSHINE_SERVER_BUSY"
                } else {
                    "SUNSHINE_SERVER_FREE"
                };
                let local_ip = match local_addr.ip() {
                    std::net::IpAddr::V4(v4) => v4.to_string(),
                    std::net::IpAddr::V6(v6) => v6
                        .to_ipv4_mapped()
                        .map(|v4| v4.to_string())
                        .unwrap_or_else(|| "127.0.0.1".to_string()),
                };
                let mac = if is_https {
                    read_mac_address()
                } else {
                    "00:00:00:00:00:00".to_string()
                };
                let max_hevc = if self.hevc_enabled() {
                    "1869449984"
                } else {
                    "0"
                };
                let codec_support = self.codec_mode_support();
                let xml = format!(
                    "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<root status_code=\"200\">\
<hostname>{}</hostname>\
<appversion>7.1.450.-1</appversion>\
<GfeVersion>3.23.0.74</GfeVersion>\
<uniqueid>{}</uniqueid>\
<HttpsPort>{}</HttpsPort>\
<ExternalPort>{}</ExternalPort>\
<MaxLumaPixelsHEVC>{}</MaxLumaPixelsHEVC>\
<mac>{}</mac>\
<LocalIP>{}</LocalIP>\
<ServerCodecModeSupport>{}</ServerCodecModeSupport>\
<PairStatus>{}</PairStatus>\
<currentgame>{}</currentgame>\
<state>{}</state>\
</root>",
                    xml_escape(&cfg.hostname),
                    xml_escape(&cfg.unique_id),
                    cfg.https_port,
                    cfg.http_port,
                    max_hevc,
                    mac,
                    local_ip,
                    codec_support,
                    pair_status,
                    current_game,
                    state
                );
                (200, "application/xml", xml.into_bytes())
            }
            "/pair" => {
                let xml = self
                    .pairing
                    .handle_pair(params, peer_addr.ip().to_string(), is_https)
                    .await;
                (200, "application/xml", xml.into_bytes())
            }
            "/unpair" => {
                if let Some(c) = authorized_client {
                    let _ = self.store.remove_client(&c.id);
                }
                let xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"200\"/>";
                (200, "application/xml", xml.as_bytes().to_vec())
            }
            "/applist" => {
                let xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<root status_code=\"200\">\
<App><IsHdrSupported>0</IsHdrSupported><AppTitle>NanoKVM Desktop</AppTitle><ID>1</ID></App>\
</root>";
                (200, "application/xml", xml.as_bytes().to_vec())
            }
            "/appasset" => {
                // Tiny valid 1x1 PNG so Moonlight never errors on boxart fetch
                const TINY_PNG: &[u8] = &[
                    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49,
                    0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02,
                    0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44,
                    0x41, 0x54, 0x08, 0xD7, 0x63, 0x60, 0xA0, 0x0E, 0x00, 0x00, 0x00, 0x22, 0x00,
                    0x01, 0x9E, 0x2B, 0xC6, 0xE7, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
                    0xAE, 0x42, 0x60, 0x82,
                ];
                (200, "image/png", TINY_PNG.to_vec())
            }
            "/launch" | "/resume" => {
                let Some(rikey_hex) = params.get("rikey") else {
                    let xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"400\" status_message=\"Missing rikey\"><gamesession>0</gamesession></root>";
                    return (200, "application/xml", xml.as_bytes().to_vec());
                };
                let rikey_vec = match hex::decode(rikey_hex) {
                    Ok(v) if v.len() == 16 => v,
                    _ => {
                        let xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"400\" status_message=\"Invalid rikey\"><gamesession>0</gamesession></root>";
                        return (200, "application/xml", xml.as_bytes().to_vec());
                    }
                };
                let mut rikey = [0u8; 16];
                rikey.copy_from_slice(&rikey_vec);
                let rikey_id = params
                    .get("rikeyid")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0);
                let app_id = params
                    .get("appid")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(1)
                    .max(1);

                let cfg = self.store.config.read().clone();
                let (mut width, mut height, mut fps) = (1920u16, 1080u16, cfg.max_fps);
                if let Some(mode) = params.get("mode") {
                    let mut parts = mode.split('x');
                    if let (Some(w), Some(h), Some(f)) = (parts.next(), parts.next(), parts.next()) {
                        width = w.parse().unwrap_or(1920).clamp(640, 1920);
                        height = h.parse().unwrap_or(1080).clamp(480, 1080);
                        fps = f.parse::<u16>().unwrap_or(cfg.max_fps).min(cfg.max_fps).max(1);
                    }
                }

                let mut av_ping_payload = [0u8; 16];
                rand::thread_rng().fill_bytes(&mut av_ping_payload);
                let control_connect_data = rand::thread_rng().next_u32();

                let default_codec = if self.hevc_enabled() {
                    VideoCodec::H265
                } else {
                    VideoCodec::H264
                };
                let client_name = authorized_client
                    .map(|c| c.name)
                    .unwrap_or_else(|| peer_addr.ip().to_string());

                // Stop any prior session cleanly before raising a new one
                self.sessions.stop_active();

                let launch = Arc::new(LaunchSession {
                    id: self.sessions.alloc_id(),
                    app_id,
                    rikey,
                    rikey_id,
                    av_ping_payload,
                    av_ping_payload_hex: hex::encode_upper(av_ping_payload),
                    control_connect_data,
                    width,
                    height,
                    fps,
                    bitrate_kbps: cfg.max_bitrate_kbps,
                    packet_size: 1392,
                    codec: default_codec,
                    fec_percentage: cfg.fec_percentage,
                    min_required_fec_packets: 0,
                    control_encrypted_v2: true,
                    audio_encrypted: true,
                    client_name,
                });
                self.sessions.set_pending(launch);

                let local_ip = match local_addr.ip() {
                    std::net::IpAddr::V4(v4) => v4.to_string(),
                    std::net::IpAddr::V6(v6) => v6
                        .to_ipv4_mapped()
                        .map(|v4| v4.to_string())
                        .unwrap_or_else(|| "127.0.0.1".to_string()),
                };
                let xml = format!(
                    "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<root status_code=\"200\">\
<sessionUrl0>rtsp://{local_ip}:{}</sessionUrl0>\
<gamesession>1</gamesession>\
</root>",
                    cfg.rtsp_port
                );
                (200, "application/xml", xml.into_bytes())
            }
            "/cancel" => {
                self.sessions.stop_active();
                let _ = self.hal.hid.release_all();
                let xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"200\"><cancel>1</cancel></root>";
                (200, "application/xml", xml.as_bytes().to_vec())
            }
            _ => {
                let xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"404\"/>";
                (404, "application/xml", xml.as_bytes().to_vec())
            }
        }
    }
}

pub async fn run_http_server(ctx: Arc<NvHttpContext>, port: u16) -> Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", port)).await?;
    tracing::info!("Moonlight HTTP server listening on 0.0.0.0:{port}");
    loop {
        let (stream, peer) = listener.accept().await?;
        let local = stream.local_addr().unwrap_or_else(|_| "127.0.0.1:0".parse().unwrap());
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _ = serve_conn(stream, ctx, false, peer, local, None).await;
        });
    }
}

pub async fn run_https_server(ctx: Arc<NvHttpContext>, port: u16) -> Result<()> {
    let acceptor = build_tls_acceptor(&ctx.store)?;
    let listener = TcpListener::bind(("0.0.0.0", port)).await?;
    tracing::info!("Moonlight HTTPS (mTLS) server listening on 0.0.0.0:{port}");
    loop {
        let (tcp, peer) = listener.accept().await?;
        let local = tcp.local_addr().unwrap_or_else(|_| "127.0.0.1:0".parse().unwrap());
        let acceptor = acceptor.clone();
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            let peer_cert_der = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|c| c.to_vec());
            let _ = serve_conn(tls, ctx, true, peer, local, peer_cert_der).await;
        });
    }
}

async fn serve_conn<S>(
    mut stream: S,
    ctx: Arc<NvHttpContext>,
    is_https: bool,
    peer: SocketAddr,
    local: SocketAddr,
    peer_cert_der: Option<Vec<u8>>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 8192];
    let mut filled = 0usize;
    let header_end = loop {
        if filled >= buf.len() {
            buf.resize(buf.len() * 2, 0);
            if buf.len() > 65536 {
                return Err(anyhow!("HTTP request headers too large"));
            }
        }
        let n = stream.read(&mut buf[filled..]).await?;
        if n == 0 {
            return Ok(());
        }
        filled += n;
        if let Some(pos) = find_header_end(&buf[..filled]) {
            break pos;
        }
    };

    let head = std::str::from_utf8(&buf[..header_end]).unwrap_or("");
    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let _method = parts.next().unwrap_or("GET");
    let raw_target = parts.next().unwrap_or("/");
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_target, ""),
    };
    let params = parse_query(query);

    let (status, content_type, body) = ctx
        .handle_request(
            path,
            &params,
            is_https,
            peer,
            local,
            peer_cert_der.as_deref(),
        )
        .await;

    let reason = match status {
        200 => "OK",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub fn parse_query(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn read_mac_address() -> String {
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "lo" {
                continue;
            }
            if let Ok(mac) = std::fs::read_to_string(entry.path().join("address")) {
                let m = mac.trim().to_ascii_uppercase();
                if m.len() == 17 && m != "00:00:00:00:00:00" {
                    return m;
                }
            }
        }
    }
    "02:00:00:00:00:01".to_string()
}
