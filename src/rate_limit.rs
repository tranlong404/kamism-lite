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

pub struct RateLimiter {
    buckets: DashMap<String, Bucket>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: DashMap::new(),
        }
    }

    /// Fixed-window rate check. Returns true if allowed, false if rate-limited.
    pub fn check(&self, scope: &str, key: &str, max_requests: u32, window_secs: u64) -> bool {
        let map_key = format!("{}:{}", scope, key);
        let now = Instant::now();
        let window = Duration::from_secs(window_secs);

        // Periodic lightweight sweep when map grows large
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
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            // Walk right-to-left skipping trusted proxies; take first untrusted IP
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
