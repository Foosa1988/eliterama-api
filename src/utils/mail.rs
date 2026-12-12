//! Email sending for ELITERAMA
//!
//! If SMTP_HOST is configured, emails go through real SMTP (lettre).
//! Otherwise they are written to the `outbox/` directory for dev inspection.

use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use std::env;
use std::path::PathBuf;

use crate::errors::{AppError, Result};

fn smtp_configured() -> bool {
    env::var("SMTP_HOST").map(|h| !h.is_empty()).unwrap_or(false)
}

fn from_address() -> String {
    env::var("SMTP_FROM").unwrap_or_else(|_| "noreply@eliterama.fr".to_string())
}

fn outbox_dir() -> PathBuf {
    let dir = PathBuf::from(env::var("EMAIL_OUTBOX_DIR").unwrap_or_else(|_| "./outbox".to_string()));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Send an email. In dev mode (no SMTP configured), writes to `outbox/` as a
/// readable file so verification links remain testable without a mail server.
/// Priority: Brevo HTTPS API (BREVO_API_KEY) > SMTP (SMTP_HOST) > outbox file.
/// Railway Hobby blocks outbound SMTP ports, hence the HTTPS API path.
pub async fn send_email(to: &str, subject: &str, body_text: &str) -> Result<()> {
    if let Ok(key) = env::var("BREVO_API_KEY") {
        if !key.trim().is_empty() {
            return send_via_brevo_api(&key, to, subject, body_text).await;
        }
    }
    if smtp_configured() {
        send_via_smtp(to, subject, body_text).await
    } else {
        write_to_outbox(to, subject, body_text)
    }
}

/// Send via Brevo transactional HTTPS API (port 443 — allowed on all hosts).
async fn send_via_brevo_api(
    api_key: &str,
    to: &str,
    subject: &str,
    body_text: &str,
) -> Result<()> {
    let from_mb: Mailbox = from_address()
        .parse()
        .map_err(|_| AppError::Internal("Invalid SMTP_FROM address".to_string()))?;

    let mut sender = serde_json::json!({ "email": from_mb.email.to_string() });
    if let Some(name) = &from_mb.name {
        sender["name"] = serde_json::json!(name);
    }

    let mut payload = serde_json::json!({
        "sender": sender,
        "to": [{ "email": to }],
        "subject": subject,
        "textContent": body_text,
    });
    if let Ok(reply_to) = env::var("SMTP_REPLY_TO") {
        if let Ok(mb) = reply_to.trim().parse::<Mailbox>() {
            payload["replyTo"] = serde_json::json!({ "email": mb.email.to_string() });
        }
    }

    let resp = reqwest::Client::new()
        .post("https://api.brevo.com/v3/smtp/email")
        .header("api-key", api_key.trim())
        .header("accept", "application/json")
        .json(&payload)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Brevo API request failed: {}", e)))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(AppError::Internal(format!(
            "Brevo API error {}: {}",
            status, body
        )));
    }

    log::info!("📧 Email sent to {} via Brevo API", to);
    Ok(())
}

fn write_to_outbox(to: &str, subject: &str, body_text: &str) -> Result<()> {
    let filename = format!(
        "{}_{}.eml",
        chrono::Utc::now().format("%Y%m%d_%H%M%S"),
        to.replace('@', "_at_").replace('.', "_")
    );
    let path = outbox_dir().join(&filename);
    let content = format!(
        "To: {}\r\nFrom: {}\r\nSubject: {}\r\n\r\n{}",
        to,
        from_address(),
        subject,
        body_text
    );
    std::fs::write(&path, &content).map_err(|e| {
        AppError::Internal(format!("Failed to write outbox email: {}", e))
    })?;
    log::info!("📧 Dev email written to {} (to: {})", path.display(), to);
    if let Some(link) = body_text
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("http"))
    {
        log::info!("🔗 Lien d'action : {}", link);
    }
    Ok(())
}

async fn send_via_smtp(to: &str, subject: &str, body_text: &str) -> Result<()> {
    let host = env::var("SMTP_HOST").unwrap_or_default();
    let port: u16 = env::var("SMTP_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(587);
    let user = env::var("SMTP_USER").unwrap_or_default().trim().to_string();
    // Les mots de passe d'application Google sont affichés avec des espaces
    // ("xxxx xxxx xxxx xxxx") mais le secret réel ne contient que les lettres.
    let pass = env::var("SMTP_PASS")
        .unwrap_or_default()
        .replace(char::is_whitespace, "");

    let to_mb: Mailbox = to
        .parse()
        .map_err(|_| AppError::Validation(format!("Invalid email address: {}", to)))?;
    let from_mb: Mailbox = from_address()
        .parse()
        .map_err(|_| AppError::Internal("Invalid SMTP_FROM address".to_string()))?;

    let mut builder = Message::builder()
        .from(from_mb)
        .to(to_mb)
        .subject(subject);

    if let Ok(reply_to) = env::var("SMTP_REPLY_TO") {
        if let Ok(mb) = reply_to.trim().parse::<Mailbox>() {
            builder = builder.reply_to(mb);
        }
    }

    let email = builder
        .body(body_text.to_string())
        .map_err(|e| AppError::Internal(format!("Failed to build email: {}", e)))?;

    // Port 465 = TLS implicite (relay), autres ports = STARTTLS (submission 587)
    let builder = if port == 465 {
        AsyncSmtpTransport::<Tokio1Executor>::relay(&host)
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&host)
    }
    .map_err(|e| AppError::Internal(format!("SMTP relay error: {}", e)))?
    .port(port);

    let mailer: AsyncSmtpTransport<Tokio1Executor> = if user.is_empty() {
        builder.build()
    } else {
        builder.credentials(Credentials::new(user, pass)).build()
    };

    mailer.send(email).await.map_err(|e| {
        AppError::Internal(format!("Failed to send email: {}", e))
    })?;

    log::info!("📧 Email sent to {} via {}", to, host);
    Ok(())
}
