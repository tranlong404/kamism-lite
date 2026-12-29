use crate::crypto::sign_webhook;
use chrono::Utc;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::time::Duration;
use url::Url;

fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast(),
    }
}

pub fn validate_webhook_url(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("Invalid webhook URL: {}", e))?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => return Err("Webhook URL must use http or https".to_string()),
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "Webhook URL must include a host".to_string())?;
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".local") || lower.ends_with(".internal") {
        return Err("Webhook URL cannot target localhost or internal hosts".to_string());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_disallowed_ip(ip) {
            return Err("Webhook URL cannot target private or loopback IPs".to_string());
        }
    }
    Ok(())
}

pub fn dispatch_webhook(url: String, secret: String, event: &'static str, data: Value) {
    if url.trim().is_empty() {
        return;
    }

    tokio::spawn(async move {
        if let Err(e) = validate_webhook_url(&url) {
            tracing::warn!("Blocked webhook URL {}: {}", url, e);
            return;
        }

        if let Ok(parsed) = Url::parse(&url) {
            if let Some(host) = parsed.host_str() {
                let port = parsed.port_or_known_default().unwrap_or(443);
                if let Ok(addrs) = tokio::net::lookup_host((host, port)).await {
                    for addr in addrs {
                        if is_disallowed_ip(addr.ip()) {
                            tracing::warn!(
                                "Blocked webhook DNS resolution to private IP {}",
                                addr.ip()
                            );
                            return;
                        }
                    }
                }
            }
        }

        let payload = json!({
            "event": event,
            "timestamp": Utc::now().to_rfc3339(),
            "data": data,
        });
        let body_bytes = match serde_json::to_vec(&payload) {
            Ok(b) => b,
            Err(_) => return,
        };

        let client = match reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
        {
            Ok(c) => c,
            Err(_) => return,
        };

        let mut req = client
            .post(&url)
            .header("Content-Type", "application/json")
            .header("User-Agent", "KamiSM-Lite-Webhook/1.0")
            .header("X-KamiSM-Event", event);

        if !secret.trim().is_empty() {
            req = req.header("X-KamiSM-Signature", sign_webhook(&secret, &body_bytes));
        }

        if let Err(e) = req.body(body_bytes).send().await {
            tracing::debug!("Webhook delivery failed ({}): {}", url, e);
        }
    });
}
