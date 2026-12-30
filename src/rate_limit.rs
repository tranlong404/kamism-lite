use crate::config::CidrBlock;
use axum::http::HeaderMap;
use dashmap::DashMap;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

#[derive(Debug)]
struct Bucket {
    count: u32,
    window_start: Instant,
}

#[derive(Debug)]
struct FailureState {
    count: u32,
    locked_until: Option<Instant>,
    last_seen: Instant,
}

#[derive(Debug)]
struct CardVelocity {
    window_start: Instant,
    subnets: HashSet<String>,
    streams: u32,
}

#[derive(Clone, Debug)]
pub struct ActiveSession {
    pub app_id: String,
    pub card_id: String,
    pub card_code: String,
    pub device_id: String,
    pub created_at: Instant,
    pub last_seen: Instant,
}

pub struct RateLimiter {
    buckets: DashMap<String, Bucket>,
    failures: DashMap<String, FailureState>,
    velocities: DashMap<String, CardVelocity>,
    sessions: DashMap<String, ActiveSession>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: DashMap::new(),
            failures: DashMap::new(),
            velocities: DashMap::new(),
            sessions: DashMap::new(),
        }
    }

    /// Fixed-window rate check. Returns true if allowed, false if rate-limited.
    pub fn check(&self, scope: &str, key: &str, max_requests: u32, window_secs: u64) -> bool {
        let map_key = format!("{}:{}", scope, key);
        let now = Instant::now();
        let window = Duration::from_secs(window_secs);

        if self.buckets.len() > 10_000 {
            self.buckets
                .retain(|_, v| now.duration_since(v.window_start) < Duration::from_secs(300));
        }

        let mut entry = self.buckets.entry(map_key).or_insert(Bucket {
            count: 0,
            window_start: now,
        });

        if now.duration_since(entry.window_start) >= window {
            entry.count = 1;
            entry.window_start = now;
            return true;
        }

        if entry.count >= max_requests {
            return false;
        }

        entry.count += 1;
        true
    }

    pub fn is_locked(&self, key: &str) -> bool {
        let now = Instant::now();
        if let Some(entry) = self.failures.get(key) {
            if let Some(until) = entry.locked_until {
                return now < until;
            }
        }
        false
    }

    /// Records a failed auth attempt; returns true when the key newly transitions into lockout.
    pub fn record_failure(&self, key: &str, threshold: u32, lock_secs: u64) -> bool {
        let now = Instant::now();
        if self.failures.len() > 10_000 {
            self.failures
                .retain(|_, v| now.duration_since(v.last_seen) < Duration::from_secs(3600));
        }

        let mut entry = self.failures.entry(key.to_string()).or_insert(FailureState {
            count: 0,
            locked_until: None,
            last_seen: now,
        });

        if let Some(until) = entry.locked_until {
            if now < until {
                entry.last_seen = now;
                return false;
            }
            entry.count = 0;
            entry.locked_until = None;
        }

        entry.last_seen = now;
        entry.count = entry.count.saturating_add(1);
        if entry.count >= threshold {
            entry.locked_until = Some(now + Duration::from_secs(lock_secs));
            return true;
        }
        false
    }

    pub fn clear_failures(&self, key: &str) {
        self.failures.remove(key);
    }

    /// Tracks distinct IPv4 /24 (or IPv6 /48) subnets per card_code in a 1h window.
    /// Returns true if max_subnets > 0 and distinct subnets exceed max_subnets.
    pub fn record_subnet_and_check(&self, card_code: &str, ip: &str, max_subnets: u32) -> bool {
        if max_subnets == 0 {
            return false;
        }
        let now = Instant::now();
        if self.velocities.len() > 10_000 {
            self.velocities
                .retain(|_, v| now.duration_since(v.window_start) < Duration::from_secs(3600));
        }

        let subnet = subnet_key(ip);
        let mut entry = self
            .velocities
            .entry(card_code.to_string())
            .or_insert_with(|| CardVelocity {
                window_start: now,
                subnets: HashSet::new(),
                streams: 0,
            });

        if now.duration_since(entry.window_start) >= Duration::from_secs(3600) {
            entry.window_start = now;
            entry.subnets.clear();
            entry.streams = 0;
        }

        entry.subnets.insert(subnet);
        entry.subnets.len() > max_subnets as usize
    }

    /// Tracks payload streams per card_code in a 1h window.
    /// Returns true if max_streams > 0 and streams exceed max_streams.
    pub fn record_stream_and_check(&self, card_code: &str, max_streams: u32) -> bool {
        if max_streams == 0 {
            return false;
        }
        let now = Instant::now();
        let mut entry = self
            .velocities
            .entry(card_code.to_string())
            .or_insert_with(|| CardVelocity {
                window_start: now,
                subnets: HashSet::new(),
                streams: 0,
            });

        if now.duration_since(entry.window_start) >= Duration::from_secs(3600) {
            entry.window_start = now;
            entry.subnets.clear();
            entry.streams = 0;
        }

        entry.streams = entry.streams.saturating_add(1);
        entry.streams > max_streams
    }

    pub fn create_session(
        &self,
        token: String,
        app_id: String,
        card_id: String,
        card_code: String,
        device_id: String,
    ) {
        let now = Instant::now();
        if self.sessions.len() > 20_000 {
            self.sessions
                .retain(|_, v| now.duration_since(v.last_seen) < Duration::from_secs(900));
        }
        self.sessions.insert(
            token,
            ActiveSession {
                app_id,
                card_id,
                card_code,
                device_id,
                created_at: now,
                last_seen: now,
            },
        );
    }

    pub fn touch_session(
        &self,
        token: &str,
        app_id: &str,
        device_id: &str,
    ) -> Option<ActiveSession> {
        let now = Instant::now();
        let mut entry = self.sessions.get_mut(token)?;
        if now.duration_since(entry.last_seen) >= Duration::from_secs(900) {
            drop(entry);
            self.sessions.remove(token);
            return None;
        }
        if entry.app_id != app_id || entry.device_id != device_id {
            return None;
        }
        entry.last_seen = now;
        Some(entry.clone())
    }

    pub fn revoke_card_sessions(&self, card_code: &str) {
        self.sessions.retain(|_, v| v.card_code != card_code);
    }
}

fn subnet_key(raw_ip: &str) -> String {
    match raw_ip.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
        Err(_) => raw_ip.trim().to_string(),
    }
}

pub fn extract_client_ip(
    peer: Option<SocketAddr>,
    headers: &HeaderMap,
    trusted_proxies: &[CidrBlock],
) -> String {
    let peer_ip = peer.map(|s| s.ip());
    let is_trusted = match peer_ip {
        Some(ip) => trusted_proxies.iter().any(|cidr| cidr.contains(ip)),
        None => !trusted_proxies.is_empty(),
    };

    if is_trusted {
        if let Some(cf_ip) = headers.get("cf-connecting-ip").and_then(|v| v.to_str().ok()) {
            if let Ok(ip) = cf_ip.trim().parse::<IpAddr>() {
                return ip.to_string();
            }
        }
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            let ips: Vec<IpAddr> = xff
                .split(',')
                .filter_map(|s| s.trim().parse::<IpAddr>().ok())
                .collect();
            for ip in ips.iter().rev() {
                if !trusted_proxies.iter().any(|cidr| cidr.contains(*ip)) {
                    return ip.to_string();
                }
            }
            if let Some(first) = ips.first() {
                return first.to_string();
            }
        }
        if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            if let Ok(ip) = xri.trim().parse::<IpAddr>() {
                return ip.to_string();
            }
        }
    }

    peer_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}
