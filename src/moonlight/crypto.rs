use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Nonce, Tag};
use anyhow::{anyhow, Context, Result};
use cbc::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
use cbc::Encryptor as CbcEncryptor;
use rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::{SignatureEncoding, Signer, Verifier};
use rsa::RsaPrivateKey;
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

type Aes128CbcEnc = CbcEncryptor<Aes128>;

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

/// Derive 16-byte AES pairing key: SHA256(salt || pin_ascii)[0..16].
pub fn derive_pairing_aes_key(salt: &[u8; 16], pin: &str) -> [u8; 16] {
    let mut buf = Vec::with_capacity(16 + pin.len());
    buf.extend_from_slice(salt);
    buf.extend_from_slice(pin.as_bytes());
    let hash = sha256(&buf);
    let mut key = [0u8; 16];
    key.copy_from_slice(&hash[..16]);
    key
}

/// AES-128-ECB encrypt (exact multiple of 16 bytes, no padding — matches Moonlight Pairing.c).
pub fn aes_ecb_encrypt(key: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>> {
    if plaintext.is_empty() || plaintext.len() % 16 != 0 {
        return Err(anyhow!(
            "AES-ECB plaintext length {} is not a positive multiple of 16",
            plaintext.len()
        ));
    }
    let cipher = Aes128::new_from_slice(key).context("aes key")?;
    let mut out = plaintext.to_vec();
    for chunk in out.chunks_exact_mut(16) {
        cipher.encrypt_block(chunk.into());
    }
    Ok(out)
}

/// AES-128-ECB decrypt (exact multiple of 16 bytes, no padding).
pub fn aes_ecb_decrypt(key: &[u8; 16], ciphertext: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(anyhow!(
            "AES-ECB ciphertext length {} is not a positive multiple of 16",
            ciphertext.len()
        ));
    }
    let cipher = Aes128::new_from_slice(key).context("aes key")?;
    let mut out = ciphertext.to_vec();
    for chunk in out.chunks_exact_mut(16) {
        cipher.decrypt_block(chunk.into());
    }
    Ok(out)
}

/// AES-128-CBC encrypt with PKCS7 padding (Moonlight audio RTP packets).
pub fn aes_cbc_encrypt_audio(key: &[u8; 16], iv: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>> {
    let enc = Aes128CbcEnc::new(key.into(), iv.into());
    let mut buf = vec![0u8; plaintext.len() + 16];
    buf[..plaintext.len()].copy_from_slice(plaintext);
    let out = enc
        .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
        .map_err(|_| anyhow!("AES-CBC encrypt overflow"))?;
    Ok(out.to_vec())
}

/// Build Moonlight SS_ENC_CONTROL_V2 12-byte GCM IV:
/// bytes 0..4 = seq LE, bytes 10 = 'C' (client) or 'H' (host), byte 11 = 'C'.
pub fn control_gcm_iv(seq: u32, from_host: bool) -> [u8; 12] {
    let mut iv = [0u8; 12];
    iv[..4].copy_from_slice(&seq.to_le_bytes());
    iv[10] = if from_host { b'H' } else { b'C' };
    iv[11] = b'C';
    iv
}

/// Encrypt a Moonlight ENet control packet (NVCTL_ENCRYPTED_PACKET_HEADER).
/// Wire format: `[type:u16le=0x0001][len:u16le=4+16+pt.len()][seq:u32le][tag:16B][ciphertext]`.
pub fn encrypt_control_v2(
    key: &[u8; 16],
    seq: u32,
    v2_plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes128Gcm::new_from_slice(key).context("gcm key")?;
    let iv = control_gcm_iv(seq, true);
    let nonce = Nonce::from_slice(&iv);
    let mut ct = v2_plaintext.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(nonce, b"", &mut ct)
        .map_err(|_| anyhow!("AES-GCM encrypt failed"))?;

    let payload_len = (4 + 16 + ct.len()) as u16;
    let mut out = Vec::with_capacity(4 + payload_len as usize);
    out.extend_from_slice(&0x0001u16.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(tag.as_slice());
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a Moonlight ENet control packet (`NVCTL_ENCRYPTED_PACKET_HEADER`, type `0x0001`).
/// Returns `(seq, plaintext)`.
pub fn decrypt_control_v2(key: &[u8; 16], packet: &[u8]) -> Result<(u32, Vec<u8>)> {
    if packet.len() < 8 + 16 + 4 {
        return Err(anyhow!("encrypted control packet too short: {}", packet.len()));
    }
    let hdr_type = u16::from_le_bytes([packet[0], packet[1]]);
    if hdr_type != 0x0001 {
        return Err(anyhow!("unexpected encrypted header type: {hdr_type:#x}"));
    }
    let len = u16::from_le_bytes([packet[2], packet[3]]) as usize;
    if packet.len() < 4 + len || len < 4 + 16 + 4 {
        return Err(anyhow!("control packet length mismatch"));
    }
    let seq = u32::from_le_bytes([packet[4], packet[5], packet[6], packet[7]]);
    let tag = Tag::from_slice(&packet[8..24]);
    let mut ct = packet[24..4 + len].to_vec();

    let cipher = Aes128Gcm::new_from_slice(key).context("gcm key")?;
    let iv = control_gcm_iv(seq, false);
    let nonce = Nonce::from_slice(&iv);
    cipher
        .decrypt_in_place_detached(nonce, b"", &mut ct, tag)
        .map_err(|_| anyhow!("control AES-GCM tag verification failed"))?;
    Ok((seq, ct))
}

/// Extract the raw X.509 signature bytes (ASN.1 signatureValue BIT STRING) from a DER cert.
pub fn x509_signature_bytes_from_der(cert_der: &[u8]) -> Result<Vec<u8>> {
    let (_, cert) =
        X509Certificate::from_der(cert_der).map_err(|e| anyhow!("invalid X.509 DER: {e}"))?;
    Ok(cert.signature_value.data.to_vec())
}

/// Extract raw X.509 signature bytes from a PEM certificate string.
pub fn x509_signature_bytes_from_pem(cert_pem: &str) -> Result<Vec<u8>> {
    let mut reader = cert_pem.as_bytes();
    let cert = rustls_pemfile::certs(&mut reader)
        .next()
        .ok_or_else(|| anyhow!("no PEM certificate found"))?
        .context("parse PEM certificate")?;
    x509_signature_bytes_from_der(cert.as_ref())
}

/// Parse a PEM certificate into DER bytes.
pub fn pem_cert_to_der(cert_pem: &str) -> Result<Vec<u8>> {
    let mut reader = cert_pem.as_bytes();
    let cert = rustls_pemfile::certs(&mut reader)
        .next()
        .ok_or_else(|| anyhow!("no PEM certificate found"))?
        .context("parse PEM certificate")?;
    Ok(cert.to_vec())
}

/// RSA-PKCS1v15-SHA256 sign using PKCS#8 DER private key.
pub fn rsa_sign_sha256(pkcs8_key_der: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let priv_key = RsaPrivateKey::from_pkcs8_der(pkcs8_key_der).context("load RSA privkey")?;
    let signing_key = SigningKey::<Sha256>::new(priv_key);
    let sig = signing_key.sign(data);
    Ok(sig.to_vec())
}

/// RSA-PKCS1v15-SHA256 verify using a PEM X.509 certificate.
pub fn rsa_verify_sha256_cert_pem(cert_pem: &str, data: &[u8], sig_bytes: &[u8]) -> Result<bool> {
    let der = pem_cert_to_der(cert_pem)?;
    let (_, cert) =
        X509Certificate::from_der(&der).map_err(|e| anyhow!("invalid X.509 cert: {e}"))?;
    let spki_der = cert.public_key().raw;
    use rsa::pkcs8::DecodePublicKey;
    let pub_key =
        rsa::RsaPublicKey::from_public_key_der(spki_der).context("parse RSA public key")?;
    let verifying_key = VerifyingKey::<Sha256>::new(pub_key);
    let sig = Signature::try_from(sig_bytes).map_err(|e| anyhow!("invalid signature len: {e}"))?;
    Ok(verifying_key.verify(data, &sig).is_ok())
}
