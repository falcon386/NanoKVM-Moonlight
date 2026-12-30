use crate::config::StateStore;
use crate::hal::{Hal, MockGpioController, MockHidSink, MockVideoSource, VideoCodec};
use crate::moonlight::{
    crypto,
    enet_control::{
        dispatch_input_packet, handle_control_message_v2, KEY_DOWN_EVENT_MAGIC,
        MOUSE_MOVE_ABS_MAGIC, MOUSE_MOVE_REL_MAGIC, PTYPE_INPUT_DATA, PTYPE_REQUEST_IDR_FRAME,
        PTYPE_START_B,
    },
    nvhttp::NvHttpContext,
    pairing::PairingManager,
    rtsp::{process_rtsp_message, RtspContext},
    session::SessionCoordinator,
    video_rtp::packetize_video_frame,
};
use crate::web::{dispatch_web, WebContext};
use rand::RngCore;
use rcgen::{CertificateParams, KeyPair};
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rsa::signature::{SignatureEncoding, Signer};
use rsa::RsaPrivateKey;
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::Arc;

fn make_test_env(h265: bool) -> (
    tempfile_dir::TempDir,
    Arc<StateStore>,
    Arc<MockHidSink>,
    Arc<Hal>,
    Arc<PairingManager>,
    Arc<SessionCoordinator>,
) {
    let dir = tempfile_dir::TempDir::new();
    let store = StateStore::load_or_init(&dir.path, Some(18080)).unwrap();
    let hid = Arc::new(MockHidSink::default());
    let hal = Arc::new(Hal {
        video: Arc::new(MockVideoSource::new(h265)),
        hid: hid.clone(),
        gpio: Arc::new(MockGpioController),
    });
    let pairing = Arc::new(PairingManager::new(store.clone()));
    let sessions = SessionCoordinator::new();
    (dir, store, hid, hal, pairing, sessions)
}

mod tempfile_dir {
    use std::path::PathBuf;
    pub struct TempDir {
        pub path: PathBuf,
    }
    impl TempDir {
        pub fn new() -> Self {
            let p = std::env::temp_dir().join(format!("nkm_test_{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&p).unwrap();
            Self { path: p }
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

fn xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(&xml[start..end])
}

#[tokio::test]
async fn test_full_moonlight_pairing_handshake() {
    let (_dir, store, _hid, _hal, pairing, _sessions) = make_test_env(true);

    // Simulated Moonlight client RSA-2048 identity
    let mut rng = rand::thread_rng();
    let cli_rsa = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let cli_key_pem = cli_rsa.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
    let cli_kp = KeyPair::from_pem(&cli_key_pem).unwrap();
    let cli_cert = CertificateParams::new(vec!["Moonlight".to_string()])
        .unwrap()
        .self_signed(&cli_kp)
        .unwrap();
    let cli_cert_pem = cli_cert.pem();
    let cli_cert_der = cli_cert.der().to_vec();

    let mut salt = [0u8; 16];
    rng.fill_bytes(&mut salt);
    let pin = "4242";
    let aes_key = crypto::derive_pairing_aes_key(&salt, pin);

    // Stage 1: getservercert (async; waits on Web UI PIN submission)
    let p_clone = pairing.clone();
    let mut params1 = HashMap::new();
    params1.insert("uniqueid".to_string(), "CLIENT01".to_string());
    params1.insert("phrase".to_string(), "getservercert".to_string());
    params1.insert("salt".to_string(), hex::encode_upper(salt));
    params1.insert("clientcert".to_string(), hex::encode_upper(cli_cert_pem.as_bytes()));
    params1.insert("devicename".to_string(), "TestPC".to_string());

    let pair_fut = tokio::spawn(async move {
        p_clone
            .handle_pair(&params1, "192.168.1.50".to_string(), false)
            .await
    });

    // Wait briefly until pending appears, then submit PIN via PairingManager
    let mut submitted = false;
    for _ in 0..50 {
        let pend = pairing.pending();
        if let Some(p) = pend.first() {
            assert_eq!(p.client_name, "TestPC");
            assert!(pairing.submit_pin(Some(&p.id), pin, None));
            submitted = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(submitted, "pending pairing request did not appear");

    let xml1 = pair_fut.await.unwrap();
    assert_eq!(xml_tag(&xml1, "paired"), Some("1"));
    let server_cert_pem =
        String::from_utf8(hex::decode(xml_tag(&xml1, "plaincert").unwrap()).unwrap()).unwrap();
    let server_cert_sig = crypto::x509_signature_bytes_from_pem(&server_cert_pem).unwrap();

    // Stage 2: clientchallenge
    let mut client_challenge = [0u8; 16];
    rng.fill_bytes(&mut client_challenge);
    let ch_ct = crypto::aes_ecb_encrypt(&aes_key, &client_challenge).unwrap();
    let mut params2 = HashMap::new();
    params2.insert("uniqueid".to_string(), "CLIENT01".to_string());
    params2.insert("clientchallenge".to_string(), hex::encode_upper(ch_ct));
    let xml2 = pairing
        .handle_pair(&params2, "192.168.1.50".to_string(), false)
        .await;
    assert_eq!(xml_tag(&xml2, "paired"), Some("1"));
    let ch_resp_ct = hex::decode(xml_tag(&xml2, "challengeresponse").unwrap()).unwrap();
    let ch_resp_pt = crypto::aes_ecb_decrypt(&aes_key, &ch_resp_ct).unwrap();
    let server_hash = &ch_resp_pt[..32];
    let server_challenge = &ch_resp_pt[32..48];

    // Stage 3: serverchallengeresp
    let cli_cert_sig = crypto::x509_signature_bytes_from_der(&cli_cert_der).unwrap();
    let mut client_secret = [0u8; 16];
    rng.fill_bytes(&mut client_secret);
    let mut cli_hash_in = Vec::new();
    cli_hash_in.extend_from_slice(server_challenge);
    cli_hash_in.extend_from_slice(&cli_cert_sig);
    cli_hash_in.extend_from_slice(&client_secret);
    let cli_hash = crypto::sha256(&cli_hash_in);
    let cli_hash_ct = crypto::aes_ecb_encrypt(&aes_key, &cli_hash).unwrap();

    let mut params3 = HashMap::new();
    params3.insert("uniqueid".to_string(), "CLIENT01".to_string());
    params3.insert("serverchallengeresp".to_string(), hex::encode_upper(cli_hash_ct));
    let xml3 = pairing
        .handle_pair(&params3, "192.168.1.50".to_string(), false)
        .await;
    assert_eq!(xml_tag(&xml3, "paired"), Some("1"));
    let srv_ps = hex::decode(xml_tag(&xml3, "pairingsecret").unwrap()).unwrap();
    let server_secret = &srv_ps[..16];
    let server_sig = &srv_ps[16..];

    // Verify server hash and signature (as real Moonlight does)
    let mut srv_hash_in = Vec::new();
    srv_hash_in.extend_from_slice(&client_challenge);
    srv_hash_in.extend_from_slice(&server_cert_sig);
    srv_hash_in.extend_from_slice(server_secret);
    assert_eq!(crypto::sha256(&srv_hash_in).as_slice(), server_hash);
    assert!(crypto::rsa_verify_sha256_cert_pem(&server_cert_pem, server_secret, server_sig).unwrap());

    // Stage 4: clientpairingsecret
    let cli_priv = RsaPrivateKey::from_pkcs8_der(&cli_kp.serialize_der()).unwrap();
    let cli_signer = SigningKey::<Sha256>::new(cli_priv);
    let cli_sig = cli_signer.sign(&client_secret).to_vec();
    let mut cli_ps = Vec::new();
    cli_ps.extend_from_slice(&client_secret);
    cli_ps.extend_from_slice(&cli_sig);
    let mut params4 = HashMap::new();
    params4.insert("uniqueid".to_string(), "CLIENT01".to_string());
    params4.insert("clientpairingsecret".to_string(), hex::encode_upper(cli_ps));
    let xml4 = pairing
        .handle_pair(&params4, "192.168.1.50".to_string(), false)
        .await;
    assert_eq!(xml_tag(&xml4, "paired"), Some("1"));

    // Client must now be authorized by cert DER
    assert!(store.is_cert_authorized(&cli_cert_der).is_some());

    // Stage 5: HTTPS pairchallenge
    let mut params5 = HashMap::new();
    params5.insert("phrase".to_string(), "pairchallenge".to_string());
    let xml5 = pairing
        .handle_pair(&params5, "192.168.1.50".to_string(), true)
        .await;
    assert_eq!(xml_tag(&xml5, "paired"), Some("1"));
}

#[tokio::test]
async fn test_nvhttp_serverinfo_applist_launch_and_401() {
    let (_dir, store, _hid, hal, pairing, sessions) = make_test_env(true);
    let ctx = NvHttpContext {
        store: store.clone(),
        hal,
        pairing,
        sessions,
    };
    let peer = "192.168.1.50:12345".parse().unwrap();
    let local = "192.168.1.10:47989".parse().unwrap();

    // Unpaired HTTP serverinfo advertises HEVC (0x101 = 257)
    let (code, _, body) = ctx
        .handle_request("/serverinfo", &HashMap::new(), false, peer, local, None)
        .await;
    assert_eq!(code, 200);
    let xml = String::from_utf8(body).unwrap();
    assert_eq!(xml_tag(&xml, "ServerCodecModeSupport"), Some("257"));
    assert_eq!(xml_tag(&xml, "PairStatus"), Some("0"));

    // Unpaired HTTPS request must return 401
    let (code, _, _) = ctx
        .handle_request("/applist", &HashMap::new(), true, peer, local, None)
        .await;
    assert_eq!(code, 401);

    // Runtime H.264 fallback when H.265 unavailable
    let (_dir2, store2, _h2, hal2, pair2, sess2) = make_test_env(false);
    let ctx2 = NvHttpContext {
        store: store2,
        hal: hal2,
        pairing: pair2,
        sessions: sess2,
    };
    let (code, _, body) = ctx2
        .handle_request("/serverinfo", &HashMap::new(), false, peer, local, None)
        .await;
    assert_eq!(code, 200);
    let xml = String::from_utf8(body).unwrap();
    assert_eq!(xml_tag(&xml, "ServerCodecModeSupport"), Some("1"));
    assert_eq!(xml_tag(&xml, "MaxLumaPixelsHEVC"), Some("0"));
}

#[tokio::test]
async fn test_rtsp_handshake_hevc_and_h264() {
    let (_dir, store, _hid, hal, pairing, sessions) = make_test_env(true);
    let nvctx = NvHttpContext {
        store: store.clone(),
        hal: hal.clone(),
        pairing,
        sessions: sessions.clone(),
    };
    let mut launch_params = HashMap::new();
    launch_params.insert("rikey".to_string(), "00112233445566778899AABBCCDDEEFF".to_string());
    launch_params.insert("rikeyid".to_string(), "1".to_string());
    launch_params.insert("appid".to_string(), "1".to_string());
    launch_params.insert("mode".to_string(), "1920x1080x60".to_string());
    // Call HTTP launch handler directly (bypassing HTTPS auth for test)
    let (c, _, b) = nvctx
        .handle_request(
            "/launch",
            &launch_params,
            false,
            "192.168.1.50:1".parse().unwrap(),
            "192.168.1.10:47989".parse().unwrap(),
            None,
        )
        .await;
    assert_eq!(c, 200);
    assert!(String::from_utf8(b).unwrap().contains("rtsp://"));

    let rtsp_ctx = RtspContext {
        store,
        hal,
        sessions: sessions.clone(),
    };
    let mut sess = (*sessions.pending().unwrap()).clone();
    let mut announced = false;

    let r_opt = process_rtsp_message("OPTIONS", "rtsp://x:48010", 1, "", &mut sess, &rtsp_ctx, &mut announced);
    assert!(r_opt.starts_with("RTSP/1.0 200 OK"));

    let r_desc = process_rtsp_message("DESCRIBE", "rtsp://x:48010", 2, "", &mut sess, &rtsp_ctx, &mut announced);
    assert!(r_desc.contains("sprop-parameter-sets=AAAAAU"));
    assert!(r_desc.contains("encryptionSupported:5"));
    assert!(r_desc.contains("encryptionRequested:1"));

    let r_sv = process_rtsp_message("SETUP", "streamid=video/0/0", 3, "", &mut sess, &rtsp_ctx, &mut announced);
    assert!(r_sv.contains("server_port=47998"));
    assert!(r_sv.contains("X-SS-Ping-Payload:"));

    let r_sc = process_rtsp_message("SETUP", "streamid=control/13/0", 4, "", &mut sess, &rtsp_ctx, &mut announced);
    assert!(r_sc.contains("server_port=47999"));
    assert!(r_sc.contains("X-SS-Connect-Data:"));

    let sdp = "a=x-nv-video[0].clientViewportWd:1280\r\n\
a=x-nv-video[0].clientViewportHt:720\r\n\
a=x-nv-video[0].maxFPS:60\r\n\
a=x-ml-video.configuredBitrateKbps:4000\r\n\
a=x-nv-video[0].packetSize:1392\r\n\
a=x-nv-vqos[0].bitStreamFormat:1\r\n\
a=x-ss-general.encryptionEnabled:5\r\n";
    let r_ann = process_rtsp_message("ANNOUNCE", "streamid=control/13/0", 5, sdp, &mut sess, &rtsp_ctx, &mut announced);
    assert!(r_ann.starts_with("RTSP/1.0 200 OK"));
    assert!(announced);
    assert_eq!(sess.codec, VideoCodec::H265);
    assert_eq!(sess.width, 1280);
    assert_eq!(sess.height, 720);
    assert_eq!(sess.bitrate_kbps, 4000);
    assert!(sess.control_encrypted_v2);
    assert!(sess.audio_encrypted);

    let r_play = process_rtsp_message("PLAY", "streamid=video/0/0", 6, "", &mut sess, &rtsp_ctx, &mut announced);
    assert!(r_play.starts_with("RTSP/1.0 200 OK"));
    assert!(sessions.active().is_some());
}

#[test]
fn test_control_v2_gcm_and_hid_dispatch() {
    use aes_gcm::aead::{AeadInPlace, KeyInit};
    use aes_gcm::{Aes128Gcm, Nonce};

    let key = [0x42u8; 16];
    let seq = 7u32;

    // Build client->host encrypted V2 packet matching moonlight-common-c ControlStream.c
    let mut v2 = Vec::new();
    v2.extend_from_slice(&PTYPE_START_B.to_le_bytes());
    v2.extend_from_slice(&0u16.to_le_bytes());
    let mut ct = v2.clone();
    let iv = crypto::control_gcm_iv(seq, false);
    let tag = Aes128Gcm::new_from_slice(&key)
        .unwrap()
        .encrypt_in_place_detached(Nonce::from_slice(&iv), b"", &mut ct)
        .unwrap();

    let mut wire = Vec::new();
    wire.extend_from_slice(&0x0001u16.to_le_bytes());
    wire.extend_from_slice(&((4 + 16 + ct.len()) as u16).to_le_bytes());
    wire.extend_from_slice(&seq.to_le_bytes());
    wire.extend_from_slice(tag.as_slice());
    wire.extend_from_slice(&ct);

    let (dec_seq, dec_pt) = crypto::decrypt_control_v2(&key, &wire).unwrap();
    assert_eq!(dec_seq, seq);
    assert_eq!(dec_pt, v2);

    // Host->client packet uses 'H','C' IV
    let enc_host = crypto::encrypt_control_v2(&key, 3, &v2).unwrap();
    assert_eq!(u16::from_le_bytes([enc_host[0], enc_host[1]]), 0x0001);
    assert_eq!(u32::from_le_bytes([enc_host[4], enc_host[5], enc_host[6], enc_host[7]]), 3);

    // Input dispatch: KEY_DOWN ('A'), REL MOUSE, ABS MOUSE
    let hid = MockHidSink::default();
    let mut key_pkt = Vec::new();
    key_pkt.extend_from_slice(&10u32.to_be_bytes());
    key_pkt.extend_from_slice(&KEY_DOWN_EVENT_MAGIC.to_le_bytes());
    key_pkt.push(0); // flags
    key_pkt.extend_from_slice(&(0x41i16).to_le_bytes()); // VK_A
    key_pkt.push(0x02); // Ctrl mod
    key_pkt.extend_from_slice(&0i16.to_le_bytes());
    assert!(dispatch_input_packet(&key_pkt, &hid));

    let mut mrel = Vec::new();
    mrel.extend_from_slice(&8u32.to_be_bytes());
    mrel.extend_from_slice(&MOUSE_MOVE_REL_MAGIC.to_le_bytes());
    mrel.extend_from_slice(&15i16.to_be_bytes());
    mrel.extend_from_slice(&(-7i16).to_be_bytes());
    assert!(dispatch_input_packet(&mrel, &hid));

    let mut mabs = Vec::new();
    mabs.extend_from_slice(&14u32.to_be_bytes());
    mabs.extend_from_slice(&MOUSE_MOVE_ABS_MAGIC.to_le_bytes());
    mabs.extend_from_slice(&640i16.to_be_bytes());
    mabs.extend_from_slice(&360i16.to_be_bytes());
    mabs.extend_from_slice(&0i16.to_be_bytes());
    mabs.extend_from_slice(&1280i16.to_be_bytes());
    mabs.extend_from_slice(&720i16.to_be_bytes());
    assert!(dispatch_input_packet(&mabs, &hid));

    {
        let evs = hid.events.lock();
        assert_eq!(evs[0], "key:0x41:mod0x2:true");
        assert_eq!(evs[1], "mrel:15,-7");
        assert_eq!(evs[2], "mabs:640,360/1280x720");
    }

    // Control wrapper triggers IDR
    let sessions = SessionCoordinator::new();
    let mut idr_msg = Vec::new();
    idr_msg.extend_from_slice(&PTYPE_REQUEST_IDR_FRAME.to_le_bytes());
    idr_msg.extend_from_slice(&0u16.to_le_bytes());
    assert_eq!(handle_control_message_v2(&idr_msg, &sessions, &hid), Some(false));
    assert_eq!(sessions.idr_requests.load(std::sync::atomic::Ordering::Relaxed), 1);

    // PTYPE_INPUT_DATA wrapper
    let mut inp_msg = Vec::new();
    inp_msg.extend_from_slice(&PTYPE_INPUT_DATA.to_le_bytes());
    inp_msg.extend_from_slice(&(key_pkt.len() as u16).to_le_bytes());
    inp_msg.extend_from_slice(&key_pkt);
    assert_eq!(handle_control_message_v2(&inp_msg, &sessions, &hid), Some(false));
}

#[test]
fn test_video_rtp_packetization_and_rs_fec() {
    let mut fake_hevc = vec![0, 0, 0, 1, 0x40, 0x01, 0x0C, 0x01];
    fake_hevc.resize(8000, 0xAB);

    let (pkts, parity, next_seq) =
        packetize_video_frame(&fake_hevc, true, 42, 100, 90000, 1392, 10, 1);

    assert!(parity >= 1, "expected at least 1 FEC parity packet");
    assert_eq!(pkts.len() as u16, next_seq.wrapping_sub(100));

    // Check first packet header: RTP v2 + ext, PT=0, seq=100, SOF flag, frameIndex=42
    let p0 = &pkts[0];
    assert_eq!(p0[0], 0x90);
    assert_eq!(p0[1], 0x00);
    assert_eq!(u16::from_be_bytes([p0[2], p0[3]]), 100);
    assert_eq!(u32::from_be_bytes([p0[4], p0[5], p0[6], p0[7]]), 90000);
    // NV_VIDEO_PACKET starts at offset 16 (12 RTP + 4 reserved)
    assert_eq!(u32::from_le_bytes([p0[20], p0[21], p0[22], p0[23]]), 42);
    assert_ne!(p0[24] & 0x04, 0, "first packet must set FLAG_SOF");
    // Short frame header starts at offset 32 (16 + 16 NV_VIDEO_PACKET)
    assert_eq!(p0[32], 0x01); // headerType = short
    assert_eq!(p0[35], 0x02); // frameType = IDR
    // Annex-B VPS starts at offset 40
    assert_eq!(&p0[40..45], &[0, 0, 0, 1, 0x40]);

    // Last data packet sets FLAG_EOF
    let last_data_idx = pkts.len() - parity - 1;
    assert_ne!(pkts[last_data_idx][24] & 0x02, 0, "last data packet must set FLAG_EOF");
}

#[test]
fn test_web_api_endpoints() {
    let (_dir, store, _hid, hal, pairing, sessions) = make_test_env(true);
    let ctx = WebContext {
        store,
        hal,
        pairing,
        sessions,
    };

    let (code, _, html) = dispatch_web(&ctx, "GET", "/", b"");
    assert_eq!(code, 200);
    assert!(String::from_utf8(html).unwrap().contains("NanoKVM Moonlight"));

    let (code, _, st) = dispatch_web(&ctx, "GET", "/api/status", b"");
    assert_eq!(code, 200);
    let st_json: serde_json::Value = serde_json::from_slice(&st).unwrap();
    assert_eq!(st_json["supports_h265"], true);

    let (code, _, cfg_raw) = dispatch_web(&ctx, "GET", "/api/config", b"");
    assert_eq!(code, 200);
    let mut cfg: serde_json::Value = serde_json::from_slice(&cfg_raw).unwrap();
    cfg["hostname"] = serde_json::json!("LabKVM");
    cfg["fec_percentage"] = serde_json::json!(8);
    let (code, _, saved_raw) = dispatch_web(&ctx, "POST", "/api/config", &serde_json::to_vec(&cfg).unwrap());
    assert_eq!(code, 200);
    let saved: serde_json::Value = serde_json::from_slice(&saved_raw).unwrap();
    assert_eq!(saved["hostname"], "LabKVM");
    assert_eq!(saved["fec_percentage"], 8);

    let (code, _, _) = dispatch_web(&ctx, "POST", "/api/actions", br#"{"action":"force_idr"}"#);
    assert_eq!(code, 200);
}
