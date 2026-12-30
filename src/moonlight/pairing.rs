use crate::config::{PairedClient, StateStore};
use crate::moonlight::crypto;
use parking_lot::Mutex;
use rand::RngCore;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::oneshot;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PairPhase {
    WaitingPin,
    GetServerCert,
    ClientChallenge,
    ServerChallengeResp,
    Done,
}

struct PairSession {
    id: String,
    unique_id: String,
    client_name: String,
    client_ip: String,
    client_cert_pem: String,
    client_cert_der: Vec<u8>,
    salt: [u8; 16],
    aes_key: Option<[u8; 16]>,
    server_secret: Vec<u8>,
    server_challenge: Vec<u8>,
    client_hash: Vec<u8>,
    phase: PairPhase,
    created_at: Instant,
    pin_tx: Option<oneshot::Sender<Option<String>>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingPairingView {
    pub id: String,
    pub unique_id: String,
    pub client_name: String,
    pub client_ip: String,
    pub fingerprint: String,
    pub age_secs: u64,
}

pub struct PairingManager {
    sessions: Mutex<HashMap<String, PairSession>>,
    store: Arc<StateStore>,
}

impl PairingManager {
    pub fn new(store: Arc<StateStore>) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            store,
        }
    }

    fn expire_locked(sessions: &mut HashMap<String, PairSession>) {
        let now = Instant::now();
        sessions.retain(|_, s| now.duration_since(s.created_at) < Duration::from_secs(120));
    }

    pub fn pending(&self) -> Vec<PendingPairingView> {
        let mut sessions = self.sessions.lock();
        Self::expire_locked(&mut sessions);
        sessions
            .values()
            .filter(|s| s.phase == PairPhase::WaitingPin)
            .map(|s| PendingPairingView {
                id: s.id.clone(),
                unique_id: s.unique_id.clone(),
                client_name: s.client_name.clone(),
                client_ip: s.client_ip.clone(),
                fingerprint: crypto::sha256_hex(&s.client_cert_der),
                age_secs: s.created_at.elapsed().as_secs(),
            })
            .collect()
    }

    pub fn submit_pin(&self, id: Option<&str>, pin: &str, name: Option<&str>) -> bool {
        let pin = pin.trim();
        if pin.len() != 4 || !pin.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        let mut sessions = self.sessions.lock();
        Self::expire_locked(&mut sessions);
        let sess = if let Some(target_id) = id {
            sessions
                .values_mut()
                .find(|s| s.id == target_id && s.phase == PairPhase::WaitingPin)
        } else {
            sessions
                .values_mut()
                .find(|s| s.phase == PairPhase::WaitingPin)
        };
        let Some(sess) = sess else {
            return false;
        };
        if let Some(n) = name {
            if !n.trim().is_empty() {
                sess.client_name = n.trim().to_string();
            }
        }
        if let Some(tx) = sess.pin_tx.take() {
            let _ = tx.send(Some(pin.to_string()));
            true
        } else {
            false
        }
    }

    pub fn cancel_pending(&self, id: &str) -> bool {
        let mut sessions = self.sessions.lock();
        let target_key = sessions
            .iter()
            .find(|(_, s)| s.id == id)
            .map(|(k, _)| k.clone());
        if let Some(key) = target_key {
            if let Some(mut sess) = sessions.remove(&key) {
                if let Some(tx) = sess.pin_tx.take() {
                    let _ = tx.send(None);
                }
            }
            true
        } else {
            false
        }
    }

    fn xml_fail(msg: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"400\" status_message=\"{msg}\"><paired>0</paired></root>"
        )
    }

    /// Handles Moonlight `/pair` requests on HTTP (:47989) or HTTPS (:47984).
    pub async fn handle_pair(
        &self,
        params: &HashMap<String, String>,
        client_ip: String,
        is_https: bool,
    ) -> String {
        if let Some(phrase) = params.get("phrase") {
            if phrase == "pairchallenge" && is_https {
                return "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"200\"><paired>1</paired></root>".to_string();
            }
            if phrase == "getservercert" {
                return self.phase_getservercert(params, client_ip).await;
            }
        }
        let Some(unique_id) = params.get("uniqueid") else {
            return Self::xml_fail("Missing uniqueid");
        };
        if let Some(challenge_hex) = params.get("clientchallenge") {
            return self.phase_clientchallenge(unique_id, challenge_hex);
        }
        if let Some(resp_hex) = params.get("serverchallengeresp") {
            return self.phase_serverchallengeresp(unique_id, resp_hex);
        }
        if let Some(secret_hex) = params.get("clientpairingsecret") {
            return self.phase_clientpairingsecret(unique_id, secret_hex);
        }
        Self::xml_fail("Invalid pairing request")
    }

    async fn phase_getservercert(
        &self,
        params: &HashMap<String, String>,
        client_ip: String,
    ) -> String {
        let Some(unique_id) = params.get("uniqueid").cloned() else {
            return Self::xml_fail("Missing uniqueid");
        };
        let Some(salt_hex) = params.get("salt") else {
            return Self::xml_fail("Missing salt");
        };
        let Some(cert_hex) = params.get("clientcert") else {
            return Self::xml_fail("Missing clientcert");
        };
        let salt_vec = match hex::decode(salt_hex) {
            Ok(v) if v.len() == 16 => v,
            _ => return Self::xml_fail("Invalid salt"),
        };
        let cert_bytes = match hex::decode(cert_hex) {
            Ok(v) => v,
            Err(_) => return Self::xml_fail("Invalid clientcert hex"),
        };
        let client_cert_pem = match String::from_utf8(cert_bytes) {
            Ok(s) => s,
            Err(_) => return Self::xml_fail("Invalid clientcert utf8"),
        };
        let client_cert_der = match crypto::pem_cert_to_der(&client_cert_pem) {
            Ok(d) => d,
            Err(_) => return Self::xml_fail("Invalid client X.509 cert"),
        };

        let mut salt = [0u8; 16];
        salt.copy_from_slice(&salt_vec);
        let client_name = params
            .get("devicename")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Moonlight Client".to_string());

        let (tx, rx) = oneshot::channel();
        let sess_id = Uuid::new_v4().to_string();
        {
            let mut sessions = self.sessions.lock();
            Self::expire_locked(&mut sessions);
            sessions.insert(
                unique_id.clone(),
                PairSession {
                    id: sess_id.clone(),
                    unique_id: unique_id.clone(),
                    client_name,
                    client_ip,
                    client_cert_pem,
                    client_cert_der,
                    salt,
                    aes_key: None,
                    server_secret: Vec::new(),
                    server_challenge: Vec::new(),
                    client_hash: Vec::new(),
                    phase: PairPhase::WaitingPin,
                    created_at: Instant::now(),
                    pin_tx: Some(tx),
                },
            );
        }

        tracing::info!("Pairing request {sess_id} waiting for PIN on Web UI");
        let pin = match tokio::time::timeout(Duration::from_secs(120), rx).await {
            Ok(Ok(Some(p))) => p,
            _ => {
                self.sessions.lock().remove(&unique_id);
                return Self::xml_fail("Pairing cancelled or timed out waiting for PIN");
            }
        };

        let aes_key = crypto::derive_pairing_aes_key(&salt, &pin);
        {
            let mut sessions = self.sessions.lock();
            if let Some(sess) = sessions.get_mut(&unique_id) {
                sess.aes_key = Some(aes_key);
                sess.phase = PairPhase::GetServerCert;
            } else {
                return Self::xml_fail("Pairing session expired");
            }
        }

        let plaincert_hex = hex::encode_upper(self.store.identity.cert_pem.as_bytes());
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"200\"><paired>1</paired><plaincert>{plaincert_hex}</plaincert></root>"
        )
    }

    fn phase_clientchallenge(&self, unique_id: &str, challenge_hex: &str) -> String {
        let challenge_ct = match hex::decode(challenge_hex) {
            Ok(v) => v,
            Err(_) => return Self::xml_fail("Invalid challenge hex"),
        };

        let mut sessions = self.sessions.lock();
        let Some(sess) = sessions.get_mut(unique_id) else {
            return Self::xml_fail("Unknown pairing session");
        };
        if sess.phase != PairPhase::GetServerCert {
            sessions.remove(unique_id);
            return Self::xml_fail("Out of order clientchallenge");
        }
        let Some(key) = sess.aes_key else {
            sessions.remove(unique_id);
            return Self::xml_fail("Missing pairing key");
        };
        let Ok(decrypted) = crypto::aes_ecb_decrypt(&key, &challenge_ct) else {
            sessions.remove(unique_id);
            return Self::xml_fail("Decrypt challenge failed");
        };
        let Ok(cert_sig) = crypto::x509_signature_bytes_from_der(&self.store.identity.cert_der)
        else {
            sessions.remove(unique_id);
            return Self::xml_fail("Server cert signature error");
        };

        let mut server_secret = [0u8; 16];
        let mut server_challenge = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut server_secret);
        rand::thread_rng().fill_bytes(&mut server_challenge);

        let mut hash_input = Vec::with_capacity(decrypted.len() + cert_sig.len() + 16);
        hash_input.extend_from_slice(&decrypted);
        hash_input.extend_from_slice(&cert_sig);
        hash_input.extend_from_slice(&server_secret);
        let hash = crypto::sha256(&hash_input);

        let mut resp_pt = Vec::with_capacity(32 + 16);
        resp_pt.extend_from_slice(&hash);
        resp_pt.extend_from_slice(&server_challenge);

        let Ok(resp_ct) = crypto::aes_ecb_encrypt(&key, &resp_pt) else {
            sessions.remove(unique_id);
            return Self::xml_fail("Encrypt challenge response failed");
        };

        sess.server_secret = server_secret.to_vec();
        sess.server_challenge = server_challenge.to_vec();
        sess.phase = PairPhase::ClientChallenge;

        let resp_hex = hex::encode_upper(resp_ct);
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"200\"><paired>1</paired><challengeresponse>{resp_hex}</challengeresponse></root>"
        )
    }

    fn phase_serverchallengeresp(&self, unique_id: &str, resp_hex: &str) -> String {
        let resp_ct = match hex::decode(resp_hex) {
            Ok(v) => v,
            Err(_) => return Self::xml_fail("Invalid serverchallengeresp hex"),
        };

        let mut sessions = self.sessions.lock();
        let Some(sess) = sessions.get_mut(unique_id) else {
            return Self::xml_fail("Unknown pairing session");
        };
        if sess.phase != PairPhase::ClientChallenge {
            sessions.remove(unique_id);
            return Self::xml_fail("Out of order serverchallengeresp");
        }
        let Some(key) = sess.aes_key else {
            sessions.remove(unique_id);
            return Self::xml_fail("Missing pairing key");
        };
        let Ok(client_hash) = crypto::aes_ecb_decrypt(&key, &resp_ct) else {
            sessions.remove(unique_id);
            return Self::xml_fail("Decrypt serverchallengeresp failed");
        };
        let Ok(sig) = crypto::rsa_sign_sha256(&self.store.identity.key_der, &sess.server_secret)
        else {
            sessions.remove(unique_id);
            return Self::xml_fail("Sign server secret failed");
        };

        let mut pairing_secret = Vec::with_capacity(sess.server_secret.len() + sig.len());
        pairing_secret.extend_from_slice(&sess.server_secret);
        pairing_secret.extend_from_slice(&sig);

        sess.client_hash = client_hash;
        sess.phase = PairPhase::ServerChallengeResp;

        let secret_hex = hex::encode_upper(pairing_secret);
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"200\"><paired>1</paired><pairingsecret>{secret_hex}</pairingsecret></root>"
        )
    }

    fn phase_clientpairingsecret(&self, unique_id: &str, secret_hex: &str) -> String {
        let raw = match hex::decode(secret_hex) {
            Ok(v) if v.len() > 16 => v,
            _ => return Self::xml_fail("Invalid clientpairingsecret"),
        };

        let sess = {
            let mut sessions = self.sessions.lock();
            sessions.remove(unique_id)
        };
        let Some(sess) = sess else {
            return Self::xml_fail("Unknown pairing session");
        };
        if sess.phase != PairPhase::ServerChallengeResp {
            return Self::xml_fail("Out of order clientpairingsecret");
        }

        let client_secret = &raw[..16];
        let client_sig = &raw[16..];

        let Ok(client_x509_sig) = crypto::x509_signature_bytes_from_der(&sess.client_cert_der)
        else {
            return Self::xml_fail("Invalid client X.509 cert signature");
        };

        let mut hash_input =
            Vec::with_capacity(sess.server_challenge.len() + client_x509_sig.len() + 16);
        hash_input.extend_from_slice(&sess.server_challenge);
        hash_input.extend_from_slice(&client_x509_sig);
        hash_input.extend_from_slice(client_secret);
        let expected_hash = crypto::sha256(&hash_input);

        let same_hash = sess.client_hash.len() >= 32 && sess.client_hash[..32] == expected_hash;
        let sig_ok =
            crypto::rsa_verify_sha256_cert_pem(&sess.client_cert_pem, client_secret, client_sig)
                .unwrap_or(false);

        if !same_hash || !sig_ok {
            tracing::warn!(
                "Pairing rejected for {}: same_hash={same_hash}, sig_ok={sig_ok}",
                sess.client_ip
            );
            return "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"200\"><paired>0</paired></root>".to_string();
        }

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let client = PairedClient {
            id: Uuid::new_v4().to_string(),
            name: sess.client_name.clone(),
            cert_pem: sess.client_cert_pem,
            fingerprint: crypto::sha256_hex(&sess.client_cert_der),
            paired_at_unix: now_unix,
        };
        if let Err(e) = self.store.add_client(client) {
            tracing::error!("Failed to save paired client: {e}");
            return Self::xml_fail("Failed to persist client");
        }
        tracing::info!("Moonlight client paired successfully: {}", sess.client_name);
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><root status_code=\"200\"><paired>1</paired></root>".to_string()
    }
}
