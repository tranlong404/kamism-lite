use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::env;
use std::net::IpAddr;

#[derive(Clone, Debug)]
pub struct CidrBlock {
    pub network: IpAddr,
    pub prefix: u8,
}

impl CidrBlock {
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        if let Some((ip_str, prefix_str)) = s.split_once('/') {
            let ip: IpAddr = ip_str
                .parse()
                .with_context(|| format!("Invalid IP in TRUSTED_PROXIES: {}", ip_str))?;
            let prefix: u8 = prefix_str
                .parse()
                .with_context(|| format!("Invalid CIDR prefix in TRUSTED_PROXIES: {}", prefix_str))?;
            let max_prefix = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if prefix > max_prefix {
                bail!("CIDR prefix {} exceeds max {} for {}", prefix, max_prefix, ip);
            }
            Ok(Self { network: ip, prefix })
        } else {
            let ip: IpAddr = s
                .parse()
                .with_context(|| format!("Invalid IP in TRUSTED_PROXIES: {}", s))?;
            let prefix = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Ok(Self { network: ip, prefix })
        }
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self.network, addr) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - self.prefix);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - self.prefix);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub bind_addr: String,
    pub port: u16,
    pub db_path: String,
    pub payload_dir: String,
    pub max_payload_bytes: usize,
    pub admin_username: String,
    pub admin_password: String,
    pub jwt_secret: String,
    pub master_key: [u8; 32],
    pub signing_key_bytes: [u8; 32],
    pub signing_public_key_hex: String,
    pub auto_freeze_subnets: u32,
    pub auto_freeze_streams: u32,
    pub trusted_proxies: Vec<CidrBlock>,
    pub allowed_origins: Vec<String>,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let bind_addr = env::var("BIND_ADDR")
            .unwrap_or_else(|_| "0.0.0.0".to_string())
            .trim()
            .to_string();
        bind_addr
            .parse::<IpAddr>()
            .context("BIND_ADDR must be a valid IP address")?;

        let port: u16 = env::var("PORT")
            .unwrap_or_else(|_| "3000".to_string())
            .parse()
            .context("PORT must be a valid u16")?;

        let db_path = env::var("DB_PATH").unwrap_or_else(|_| "./data/kamism.db".to_string());
        let payload_dir =
            env::var("PAYLOAD_DIR").unwrap_or_else(|_| "./data/payloads".to_string());
        let max_payload_mb: usize = env::var("MAX_PAYLOAD_MB")
            .unwrap_or_else(|_| "32".to_string())
            .parse()
            .context("MAX_PAYLOAD_MB must be a positive integer")?;
        let max_payload_bytes = max_payload_mb.clamp(1, 512) * 1024 * 1024;

        let admin_username = env::var("ADMIN_USERNAME")
            .unwrap_or_else(|_| "admin".to_string())
            .trim()
            .to_string();
        if admin_username.is_empty() {
            bail!("ADMIN_USERNAME cannot be empty");
        }

        let admin_password = env::var("ADMIN_PASSWORD")
            .context("ADMIN_PASSWORD is required (minimum 12 characters)")?;
        if admin_password.len() < 12 {
            bail!("ADMIN_PASSWORD must be at least 12 characters long");
        }
        if admin_password == "change_this_to_a_strong_password" || admin_password == "Admin@123456" {
            bail!("ADMIN_PASSWORD cannot use a default placeholder value");
        }

        let jwt_secret =
            env::var("JWT_SECRET").context("JWT_SECRET is required (minimum 32 characters)")?;
        if jwt_secret.len() < 32 {
            bail!("JWT_SECRET must be at least 32 characters long");
        }
        if jwt_secret == "change_this_to_at_least_32_random_characters" {
            bail!("JWT_SECRET cannot use the default placeholder value");
        }

        let master_key = match env::var("MASTER_KEY") {
            Ok(raw) if !raw.trim().is_empty() => {
                let bytes = hex::decode(raw.trim())
                    .context("MASTER_KEY must be a 64-character hex string (32 bytes)")?;
                if bytes.len() != 32 {
                    bail!("MASTER_KEY must decode to exactly 32 bytes (64 hex chars)");
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                arr
            }
            _ => {
                let mut hasher = Sha256::new();
                hasher.update(jwt_secret.as_bytes());
                hasher.update(b":kamism-lite-master-key-v1");
                let digest = hasher.finalize();
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&digest);
                arr
            }
        };

        let signing_key_bytes = match env::var("SIGNING_KEY") {
            Ok(raw) if !raw.trim().is_empty() => {
                let bytes = hex::decode(raw.trim())
                    .context("SIGNING_KEY must be a 64-character hex string (32 bytes)")?;
                if bytes.len() != 32 {
                    bail!("SIGNING_KEY must decode to exactly 32 bytes (64 hex chars)");
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                arr
            }
            _ => {
                let mut hasher = Sha256::new();
                hasher.update(&master_key);
                hasher.update(b":kamism-lite-ed25519-v1");
                let digest = hasher.finalize();
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&digest);
                arr
            }
        };
        let signing_public_key_hex = crate::crypto::ed25519_public_hex(&signing_key_bytes);

        let auto_freeze_subnets: u32 = env::var("AUTO_FREEZE_SUBNETS")
            .unwrap_or_else(|_| "3".to_string())
            .parse()
            .context("AUTO_FREEZE_SUBNETS must be a non-negative integer")?;
        let auto_freeze_streams: u32 = env::var("AUTO_FREEZE_STREAMS")
            .unwrap_or_else(|_| "15".to_string())
            .parse()
            .context("AUTO_FREEZE_STREAMS must be a non-negative integer")?;

        let mut trusted_proxies = Vec::new();
        if let Ok(raw) = env::var("TRUSTED_PROXIES") {
            for part in raw.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    trusted_proxies.push(CidrBlock::parse(trimmed)?);
                }
            }
        }

        let mut allowed_origins = Vec::new();
        if let Ok(raw) = env::var("ALLOWED_ORIGINS") {
            for part in raw.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    allowed_origins.push(trimmed.to_string());
                }
            }
        }

        Ok(Self {
            bind_addr,
            port,
            db_path,
            payload_dir,
            max_payload_bytes,
            admin_username,
            admin_password,
            jwt_secret,
            master_key,
            signing_key_bytes,
            signing_public_key_hex,
            auto_freeze_subnets,
            auto_freeze_streams,
            trusted_proxies,
            allowed_origins,
        })
    }
}
