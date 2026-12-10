//! Outbound alerting: detection / recovery / tamper events as JSON webhook
//! POSTs (or an operator command, same pattern as the audit anchor).
//!
//! Alerts are best-effort and fire-and-forget from the engine thread:
//! a dead webhook endpoint must never slow detection or mitigation.
use crate::config::Config;
use crate::util::{now_str, run_status};
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct Alert {
    pub kind: String,
    pub incident_id: String,
    pub severity: String,
    pub attack: String,
    pub score: u32,
    pub detail: String,
}

pub fn summary(a: &Alert) -> String {
    format!(
        "[NIMBUSA] {} {} {} severity={} score={} — {} ({})",
        a.kind, a.incident_id, a.attack, a.severity, a.score, a.detail, now_str()
    )
}

pub fn payload_json(cfg: &Config, a: &Alert) -> String {
    let _ = cfg;
    serde_json::json!({
        "product": "NIMBUSA",
        "event": a.kind,
        "incident_id": a.incident_id,
        "severity": a.severity,
        "attack": a.attack,
        "score": a.score,
        "detail": a.detail,
        "time": now_str(),
    })
    .to_string()
}

/// Deliver one alert synchronously. Returns Ok(summary) or Err(reason).
/// The URL/command come from root-owned config; payload is passed as a
/// single argv element (curl -d) or an env var (webhook_cmd) — never
/// interpolated into a shell string.
pub fn send_blocking(cfg: &Config, a: &Alert) -> Result<String, String> {
    if !cfg.alerts_enabled {
        return Err("alerts disabled in config ([alerts] enabled)".into());
    }
    let payload = payload_json(cfg, a);
    if !cfg.alerts_webhook_cmd.trim().is_empty() {
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&cfg.alerts_webhook_cmd)
            .env("NIMBUSA_ALERT_JSON", &payload)
            .env("NIMBUSA_ALERT_EVENT", &a.kind)
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            return Ok("alert delivered via webhook_cmd".into());
        }
        return Err(format!(
            "webhook_cmd failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let url = cfg.alerts_webhook_url.trim();
    // Preset URL shapes (set via `nimbusa alerts preset ...`): telegram://
    // <token>/<chat_id>, plus native Discord/Slack webhook URLs whose APIs
    // want a {content}/{text} envelope instead of the raw payload.
    let (endpoint, body): (String, String) = if let Some(rest) = url.strip_prefix("telegram://") {
        let (token, chat) = rest
            .rsplit_once('/')
            .ok_or_else(|| "telegram preset must be telegram://<token>/<chat_id>".to_string())?;
        if token.is_empty() || chat.is_empty() {
            return Err("telegram preset must be telegram://<token>/<chat_id>".into());
        }
        (
            format!("https://api.telegram.org/bot{token}/sendMessage"),
            serde_json::json!({"chat_id": chat, "text": summary(a)}).to_string(),
        )
    } else if url.contains("discord.com/api/webhooks") {
        (url.to_string(), serde_json::json!({"content": summary(a)}).to_string())
    } else if url.contains("hooks.slack.com") {
        (url.to_string(), serde_json::json!({"text": summary(a)}).to_string())
    } else if url.starts_with("https://") || url.starts_with("http://") {
        (url.to_string(), payload)
    } else {
        return Err("alerts.webhook_url empty or not http(s)://".into());
    };
    let (ok, out) = run_status(
        "curl",
        &[
            "-s", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}", "-X", "POST", "-H",
            "Content-Type: application/json", "-d", &body, &endpoint,
        ],
    );
    if ok {
        Ok(format!("alert delivered (HTTP {})", out.trim()))
    } else {
        Err(format!("webhook POST failed: {}", out.lines().next().unwrap_or("").trim()))
    }
}

/// Fire-and-forget delivery on a detached thread (engine never blocks).
pub fn send(cfg: Config, a: Alert) {
    std::thread::Builder::new()
        .name("nimbusa-alert".into())
        .spawn(move || {
            let _ = send_blocking(&cfg, &a);
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_on() -> Config {
        Config {
            alerts_enabled: true,
            alerts_webhook_url: "http://127.0.0.1:9/hook".into(),
            ..Config::default()
        }
    }

    #[test]
    fn payload_carries_the_event() {
        let a = Alert {
            kind: "DETECTION".into(),
            incident_id: "INC-1".into(),
            severity: "CRITICAL".into(),
            attack: "HTTP FLOOD".into(),
            score: 91,
            detail: "score 91/100".into(),
        };
        let v: serde_json::Value = serde_json::from_str(&payload_json(&cfg_on(), &a)).unwrap();
        assert_eq!(v["event"], "DETECTION");
        assert_eq!(v["incident_id"], "INC-1");
        assert_eq!(v["score"], 91);
    }

    #[test]
    fn disabled_alerts_do_not_deliver() {
        let a = Alert {
            kind: "TEST".into(),
            incident_id: "-".into(),
            severity: "NORMAL".into(),
            attack: "NONE".into(),
            score: 0,
            detail: "test".into(),
        };
        let mut c = cfg_on();
        c.alerts_enabled = false;
        assert!(send_blocking(&c, &a).is_err());
        let mut c2 = cfg_on();
        c2.alerts_webhook_url = String::new();
        c2.alerts_webhook_cmd = String::new();
        assert!(send_blocking(&c2, &a).is_err());
    }
}
