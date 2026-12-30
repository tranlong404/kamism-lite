use crate::config::CidrBlock;
use axum::http::HeaderMap;
use dashmap::DashMap;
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

pub struct RateLimiter {
    buckets: DashMap<String, Bucket>,
    failures: DashMap<String, FailureState>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: DashMap::new(),
            failures: DashMap::new(),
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
