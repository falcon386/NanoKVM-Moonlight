use anyhow::{Context, Result};
use parking_lot::RwLock;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_RSA_SHA256};
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::RsaPrivateKey;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

pub const DEFAULT_CONFIG_DIR: &str = "/etc/nanokvm-moonlight";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CodecPreference {
    Auto,
    Hevc,
    H264,
}

impl Default for CodecPreference {
    fn default() -> Self {
        Self::Auto
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MouseMode {
    Auto,
    Absolute,
    Relative,
}

impl Default for MouseMode {
    fn default() -> Self {
        Self::Auto
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub hostname: String,
    pub unique_id: String,
    pub codec: CodecPreference,
    pub max_fps: u16,
    pub max_bitrate_kbps: u32,
    pub fec_percentage: u8,
    pub mouse_mode: MouseMode,
    pub audio_enabled: bool,
    pub audio_device: String,
    pub web_port: u16,
    pub web_password: String,
    pub http_port: u16,
    pub https_port: u16,
    pub rtsp_port: u16,
    pub video_port: u16,
    pub control_port: u16,
    pub audio_port: u16,
    pub libkvm_path: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            hostname: "NanoKVM-Moonlight".to_string(),
            unique_id: Uuid::new_v4().to_string().to_uppercase(),
            codec: CodecPreference::Auto,
            max_fps: 60,
            max_bitrate_kbps: 8000,
            fec_percentage: 5,
            mouse_mode: MouseMode::Auto,
            audio_enabled: false,
            audio_device: "default".to_string(),
            web_port: 80,
            web_password: String::new(),
            http_port: 47989,
            https_port: 47984,
            rtsp_port: 48010,
            video_port: 47998,
            control_port: 47999,
            audio_port: 48000,
            libkvm_path: "/kvmapp/moonlight/dl_lib/libkvm.so".to_string(),
        }
    }
}

impl AppConfig {
    pub fn sanitize(&mut self) {
        if self.hostname.trim().is_empty() {
            self.hostname = "NanoKVM-Moonlight".to_string();
        }
        if self.max_fps == 0 || self.max_fps > 60 {
            self.max_fps = 60;
        }
        self.max_bitrate_kbps = self.max_bitrate_kbps.clamp(500, 10000);
        self.fec_percentage = self.fec_percentage.min(20);
        if self.unique_id.trim().is_empty() {
            self.unique_id = Uuid::new_v4().to_string().to_uppercase();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedClient {
    pub id: String,
    pub name: String,
    pub cert_pem: String,
    pub fingerprint: String,
    pub paired_at_unix: u64,
}

#[derive(Clone)]
pub struct ServerIdentity {
    pub cert_pem: String,
    pub cert_der: Vec<u8>,
    pub key_pem: String,
    pub key_der: Vec<u8>,
}

pub struct StateStore {
    pub dir: PathBuf,
    pub config: RwLock<AppConfig>,
    pub clients: RwLock<Vec<PairedClient>>,
    pub identity: ServerIdentity,
}

impl StateStore {
    pub fn load_or_init(dir: impl AsRef<Path>, web_port_override: Option<u16>) -> Result<Arc<Self>> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).with_context(|| format!("create config dir {}", dir.display()))?;

        let cfg_path = dir.join("config.json");
        let mut config: AppConfig = if cfg_path.exists() {
            let raw = fs::read_to_string(&cfg_path)
                .with_context(|| format!("read {}", cfg_path.display()))?;
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            AppConfig::default()
        };
        config.sanitize();
        if let Some(port) = web_port_override {
            config.web_port = port;
        }
        if !cfg_path.exists() {
            let raw = serde_json::to_string_pretty(&config)?;
            fs::write(&cfg_path, raw)?;
        }

        let clients_path = dir.join("clients.json");
        let clients: Vec<PairedClient> = if clients_path.exists() {
            let raw = fs::read_to_string(&clients_path).unwrap_or_else(|_| "[]".to_string());
            serde_json::from_str(&raw).unwrap_or_default()
        } else {
            Vec::new()
        };

        let identity = load_or_generate_identity(&dir)?;

        Ok(Arc::new(Self {
            dir,
            config: RwLock::new(config),
            clients: RwLock::new(clients),
            identity,
        }))
    }

    pub fn save_config(&self, mut new_cfg: AppConfig) -> Result<AppConfig> {
        new_cfg.sanitize();
        // Preserve unique_id and ports unless explicitly valid
        if new_cfg.http_port == 0 {
            new_cfg.http_port = 47989;
        }
        if new_cfg.https_port == 0 {
            new_cfg.https_port = 47984;
        }
        if new_cfg.rtsp_port == 0 {
            new_cfg.rtsp_port = 48010;
        }
        let cfg_path = self.dir.join("config.json");
        fs::write(&cfg_path, serde_json::to_string_pretty(&new_cfg)?)?;
        *self.config.write() = new_cfg.clone();
        Ok(new_cfg)
    }

    pub fn add_client(&self, client: PairedClient) -> Result<()> {
        let mut clients = self.clients.write();
        clients.retain(|c| c.fingerprint != client.fingerprint);
        clients.push(client);
        let path = self.dir.join("clients.json");
        fs::write(&path, serde_json::to_string_pretty(&*clients)?)?;
        Ok(())
    }

    pub fn remove_client(&self, id: &str) -> Result<bool> {
        let mut clients = self.clients.write();
        let before = clients.len();
        clients.retain(|c| c.id != id && c.fingerprint != id);
        let removed = clients.len() != before;
        if removed {
            let path = self.dir.join("clients.json");
            fs::write(&path, serde_json::to_string_pretty(&*clients)?)?;
        }
        Ok(removed)
    }

    pub fn is_cert_authorized(&self, cert_der: &[u8]) -> Option<PairedClient> {
        let fp = crate::moonlight::crypto::sha256_hex(cert_der);
        self.clients
            .read()
            .iter()
            .find(|c| c.fingerprint == fp)
            .cloned()
    }
}

fn load_or_generate_identity(dir: &Path) -> Result<ServerIdentity> {
    let cert_path = dir.join("server.pem");
    let key_path = dir.join("server.key");

    if cert_path.exists() && key_path.exists() {
        let cert_pem = fs::read_to_string(&cert_path)?;
        let key_pem = fs::read_to_string(&key_path)?;
        let mut cert_reader = cert_pem.as_bytes();
        let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader)
            .collect::<std::result::Result<_, _>>()
            .context("parse server.pem")?;
        let mut key_reader = key_pem.as_bytes();
        let key = rustls_pemfile::private_key(&mut key_reader)
            .context("parse server.key")?
            .context("no private key in server.key")?;
        if let Some(cert) = certs.into_iter().next() {
            return Ok(ServerIdentity {
                cert_pem,
                cert_der: cert.to_vec(),
                key_pem,
                key_der: key.secret_der().to_vec(),
            });
        }
    }

    // Generate RSA-2048 keypair (Moonlight clients expect RSA X.509v3 certs)
    let mut rng = rand::thread_rng();
    let rsa_key = RsaPrivateKey::new(&mut rng, 2048).context("generate RSA-2048 key")?;
    let key_pkcs8 = rsa_key
        .to_pkcs8_pem(LineEnding::LF)
        .context("encode RSA key PKCS#8")?;
    let key_pem = key_pkcs8.to_string();

    let key_pair = KeyPair::from_pem(&key_pem).context("load RSA key into rcgen")?;
    let mut params = CertificateParams::new(vec!["NVIDIA GameStream Client".to_string()])
        .context("create cert params")?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "NanoKVM-Moonlight");
    params.distinguished_name = dn;
    params.serial_number = Some(1u64.into());
    let _ = PKCS_RSA_SHA256; // ensure RSA-SHA256 signature algorithm selected by key_pair

    let cert = params.self_signed(&key_pair).context("self-sign cert")?;
    let cert_pem = cert.pem();
    let cert_der = cert.der().to_vec();
    let key_der = key_pair.serialize_der();

    fs::write(&cert_path, &cert_pem)?;
    fs::write(&key_path, &key_pem)?;

    Ok(ServerIdentity {
        cert_pem,
        cert_der,
        key_pem,
        key_der,
    })
}
