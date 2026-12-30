use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use anyhow::{anyhow, Result};
use chrono::{Duration, Utc};
use hmac::{Hmac, Mac};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

const CARD_CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    pub sub: String,
    pub iss: String,
    pub exp: usize,
    pub iat: usize,
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hash_api_key(key: &str, master_key: &[u8; 32]) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(master_key)
        .expect("HMAC accepts any key size");
    mac.update(b"kamism-api-key:");
    mac.update(key.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn sign_webhook(secret: &str, payload: &[u8]) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key size");
    mac.update(payload);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

pub fn encrypt_text(plaintext: &str, master_key: &[u8; 32]) -> Result<String> {
    let cipher = Aes256Gcm::new_from_slice(master_key)
        .map_err(|e| anyhow!("Failed to init AES-256-GCM cipher: {}", e))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|e| anyhow!("AES-256-GCM encrypt failed: {}", e))?;
    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(hex::encode(out))
}

pub fn decrypt_text(hex_blob: &str, master_key: &[u8; 32]) -> Result<String> {
    let raw = hex::decode(hex_blob).map_err(|e| anyhow!("Invalid encrypted hex: {}", e))?;
    if raw.len() < 13 {
        return Err(anyhow!("Encrypted payload too short"));
    }
    let (nonce_bytes, ciphertext) = raw.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(master_key)
        .map_err(|e| anyhow!("Failed to init AES-256-GCM cipher: {}", e))?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| anyhow!("AES-256-GCM decrypt failed: {}", e))?;
    String::from_utf8(plaintext).map_err(|e| anyhow!("Decrypted bytes not UTF-8: {}", e))
}

pub fn issue_jwt(username: &str, secret: &str) -> Result<String> {
    let now = Utc::now();
    let exp = now + Duration::hours(24);
    let claims = Claims {
        sub: username.to_string(),
        iss: "kamism-lite".to_string(),
        iat: now.timestamp() as usize,
        exp: exp.timestamp() as usize,
    };
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| anyhow!("Failed to sign JWT: {}", e))
}

pub fn verify_jwt(token: &str, secret: &str) -> Result<Claims> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_issuer(&["kamism-lite"]);
    let data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )
    .map_err(|e| anyhow!("Invalid token: {}", e))?;
    Ok(data.claims)
}

pub fn generate_api_key() -> String {
    let mut rng = rand::thread_rng();
    let mut bytes = [0u8; 24];
    rng.fill(&mut bytes);
    format!("km_live_{}", hex::encode(bytes))
}

pub fn generate_card_code(prefix: &str, segment_count: usize, segment_len: usize) -> String {
    let mut rng = rand::thread_rng();
    let clean_prefix: String = prefix
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(16)
        .collect::<String>()
        .to_ascii_uppercase();

    let mut parts = Vec::with_capacity(segment_count + 1);
    if !clean_prefix.is_empty() {
        parts.push(clean_prefix);
    }

    for _ in 0..segment_count {
        let mut seg = String::with_capacity(segment_len);
        for _ in 0..segment_len {
            let idx = rng.gen_range(0..CARD_CHARSET.len());
            seg.push(CARD_CHARSET[idx] as char);
        }
        parts.push(seg);
    }
    parts.join("-")
}

#[allow(dead_code)]
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

pub const PAYLOAD_CHUNK_SIZE: usize = 65536;

pub fn derive_chunk_nonce(base: &[u8; 12], chunk_idx: u32) -> [u8; 12] {
    let mut out = *base;
    let idx_bytes = chunk_idx.to_be_bytes();
    for i in 0..4 {
        out[8 + i] ^= idx_bytes[i];
    }
    out
}

pub fn encrypt_chunk(
    key: &[u8; 32],
    base_nonce: &[u8; 12],
    chunk_idx: u32,
    plain: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| anyhow!("Failed to init AES-256-GCM cipher: {}", e))?;
    let chunk_nonce = derive_chunk_nonce(base_nonce, chunk_idx);
    let nonce = Nonce::from_slice(&chunk_nonce);
    cipher
        .encrypt(nonce, plain)
        .map_err(|e| anyhow!("Chunk encrypt failed: {}", e))
}

pub fn decrypt_chunk(
    key: &[u8; 32],
    base_nonce: &[u8; 12],
    chunk_idx: u32,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| anyhow!("Failed to init AES-256-GCM cipher: {}", e))?;
    let chunk_nonce = derive_chunk_nonce(base_nonce, chunk_idx);
    let nonce = Nonce::from_slice(&chunk_nonce);
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| anyhow!("Chunk decrypt failed: {}", e))
}

pub fn derive_transport_key(
    api_key: &str,
    card_code: &str,
    device_id: &str,
    nonce_hex: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(
        format!("{}:{}:{}:{}", api_key, card_code, device_id, nonce_hex).as_bytes(),
    );
    let digest = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&digest);
    arr
}
