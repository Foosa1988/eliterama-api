//! OAuth 2.0 / OIDC providers (Google, Microsoft)
//!
//! Flow « authorization code » côté SPA :
//!   1. `authorize_url` → redirection du navigateur vers le provider,
//!      avec un `state` = JWT signé (nonce + provider + grade optionnel,
//!      validité 10 min). Pas de stockage serveur nécessaire.
//!   2. Le provider renvoie `code` + `state` sur `/auth/callback/{provider}`
//!      (route frontend enregistrée comme redirect_uri).
//!   3. `exchange_code` échange le code contre un access_token, puis
//!      `fetch_profile` lit l'identité via l'endpoint userinfo/Graph —
//!      pas besoin de valider un id_token (canal serveur→serveur TLS).
//!
//! Redirect URI utilisée partout : `{FRONTEND_URL}/auth/callback/{provider}`
//! — à déclarer telle quelle dans Google Cloud Console / Entra ID.

use serde::{Deserialize, Serialize};

use crate::config::AppConfig;
use crate::errors::{AppError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    Google,
    Microsoft,
}

impl Provider {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "google" => Some(Self::Google),
            "microsoft" => Some(Self::Microsoft),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Microsoft => "microsoft",
        }
    }

    /// Le provider n'est actif que si client_id ET secret sont configurés.
    pub fn is_enabled(&self, cfg: &AppConfig) -> bool {
        match self {
            Self::Google => {
                cfg.google_client_id.is_some() && cfg.google_client_secret.is_some()
            }
            Self::Microsoft => {
                cfg.microsoft_client_id.is_some() && cfg.microsoft_client_secret.is_some()
            }
        }
    }

    fn credentials<'a>(&self, cfg: &'a AppConfig) -> Result<(&'a str, &'a str)> {
        let pair = match self {
            Self::Google => (&cfg.google_client_id, &cfg.google_client_secret),
            Self::Microsoft => (&cfg.microsoft_client_id, &cfg.microsoft_client_secret),
        };
        match pair {
            (Some(id), Some(secret)) => Ok((id.as_str(), secret.as_str())),
            _ => Err(AppError::Validation(format!(
                "Connexion {} non configurée",
                self.as_str()
            ))),
        }
    }

    /// redirect_uri déclarée au provider ET renvoyée à l'échange du code.
    pub fn redirect_uri(&self, cfg: &AppConfig) -> String {
        format!(
            "{}/auth/callback/{}",
            cfg.frontend_url.trim_end_matches('/'),
            self.as_str()
        )
    }

    /// URL de consentement à ouvrir dans le navigateur.
    pub fn authorize_url(&self, cfg: &AppConfig, state: &str) -> Result<String> {
        let (client_id, _) = self.credentials(cfg)?;
        let redirect_uri = urlencoding(&self.redirect_uri(cfg));
        let state = urlencoding(state);
        let client_id = urlencoding(client_id);
        Ok(match self {
            Self::Google => format!(
                "https://accounts.google.com/o/oauth2/v2/auth?\
                 response_type=code&client_id={client_id}&redirect_uri={redirect_uri}\
                 &scope=openid%20email%20profile&state={state}&prompt=select_account"
            ),
            Self::Microsoft => format!(
                "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize?\
                 response_type=code&client_id={client_id}&redirect_uri={redirect_uri}\
                 &scope=openid%20email%20profile%20User.Read&state={state}\
                 &response_mode=query&prompt=select_account",
                tenant = cfg.microsoft_tenant,
            ),
        })
    }

    /// Échange `code` contre un `access_token` (POST form serveur→serveur).
    async fn exchange_code(&self, cfg: &AppConfig, code: &str) -> Result<String> {
        let (client_id, client_secret) = self.credentials(cfg)?;
        let token_url = match self {
            Self::Google => "https://oauth2.googleapis.com/token".to_string(),
            Self::Microsoft => format!(
                "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
                cfg.microsoft_tenant
            ),
        };
        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: Option<String>,
            error: Option<String>,
            error_description: Option<String>,
        }
        let resp = http()
            .post(&token_url)
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.redirect_uri(cfg).as_str()),
                ("client_id", client_id),
                ("client_secret", client_secret),
            ])
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("OAuth token request failed: {e}")))?;
        let body = resp
            .json::<TokenResponse>()
            .await
            .map_err(|e| AppError::Internal(format!("OAuth token parse failed: {e}")))?;
        body.access_token.ok_or_else(|| {
            log::warn!(
                "OAuth {} token exchange refused: {:?} {:?}",
                self.as_str(),
                body.error,
                body.error_description
            );
            AppError::Auth("Échec de la connexion avec le provider".to_string())
        })
    }

    /// Identité normalisée lue côté serveur avec l'access_token.
    pub async fn fetch_profile(&self, cfg: &AppConfig, code: &str) -> Result<OAuthProfile> {
        let access_token = self.exchange_code(cfg, code).await?;
        match self {
            Self::Google => {
                let v = http()
                    .get("https://openidconnect.googleapis.com/v1/userinfo")
                    .bearer_auth(&access_token)
                    .send()
                    .await
                    .map_err(|e| {
                        AppError::Internal(format!("Google userinfo failed: {e}"))
                    })?
                    .json::<serde_json::Value>()
                    .await
                    .map_err(|e| AppError::Internal(format!("Google userinfo parse: {e}")))?;
                let email_verified = v
                    .get("email_verified")
                    .map(|b| b.as_bool().unwrap_or_else(|| b.as_str() == Some("true")))
                    .unwrap_or(false);
                Ok(OAuthProfile {
                    sub: str_field(&v, "sub")?,
                    email: str_field(&v, "email")?,
                    email_verified,
                    first_name: opt_field(&v, "given_name"),
                    last_name: opt_field(&v, "family_name"),
                })
            }
            Self::Microsoft => {
                let v = http()
                    .get("https://graph.microsoft.com/v1.0/me")
                    .bearer_auth(&access_token)
                    .send()
                    .await
                    .map_err(|e| {
                        AppError::Internal(format!("Microsoft Graph failed: {e}"))
                    })?
                    .json::<serde_json::Value>()
                    .await
                    .map_err(|e| AppError::Internal(format!("Microsoft Graph parse: {e}")))?;
                // `mail` est souvent vide sur les comptes personnels :
                // on retombe sur le UPN (sauf invités externes #EXT#).
                let email = opt_field(&v, "mail")
                    .or_else(|| opt_field(&v, "userPrincipalName"))
                    .filter(|e| e.contains('@') && !e.contains("#EXT#"))
                    .ok_or_else(|| {
                        AppError::Auth(
                            "Aucun e-mail exploitable sur ce compte Microsoft".to_string(),
                        )
                    })?;
                Ok(OAuthProfile {
                    sub: str_field(&v, "id")?,
                    email,
                    // Microsoft garantit l'ownership du compte (login interactif).
                    email_verified: true,
                    first_name: opt_field(&v, "givenName"),
                    last_name: opt_field(&v, "surname"),
                })
            }
        }
    }
}

/// Identité ramenée par le provider.
pub struct OAuthProfile {
    pub sub: String,
    pub email: String,
    pub email_verified: bool,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
}

// ---------------------------------------------------------------------
// `state` anti-CSRF : JWT dédié (même secret que les sessions, mais le
// claim `pur` l'empêche d'être échangé contre une session d'auth).
// ---------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
struct OAuthStateClaims {
    /// Marqueur anti-confusion avec les JWT de session.
    pur: String,
    nonce: String,
    provider: String,
    grade: Option<String>,
    iat: usize,
    exp: usize,
}

/// Grade demandé par le visiteur sur /register (encodé dans le state).
pub struct OAuthState {
    pub grade: Option<String>,
}

pub fn sign_state(provider: Provider, grade: Option<String>, secret: &str) -> Result<String> {
    let now = chrono::Utc::now();
    let claims = OAuthStateClaims {
        pur: "oauth_state".to_string(),
        nonce: uuid::Uuid::new_v4().to_string(),
        provider: provider.as_str().to_string(),
        grade,
        iat: now.timestamp() as usize,
        exp: (now + chrono::Duration::minutes(10)).timestamp() as usize,
    };
    jsonwebtoken::encode(
        &jsonwebtoken::Header::default(),
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| AppError::Internal(format!("OAuth state sign failed: {e}")))
}

/// Vérifie signature, expiration (10 min), marqueur et provider.
pub fn verify_state(token: &str, provider: Provider, secret: &str) -> Result<OAuthState> {
    let data = jsonwebtoken::decode::<OAuthStateClaims>(
        token,
        &jsonwebtoken::DecodingKey::from_secret(secret.as_bytes()),
        &jsonwebtoken::Validation::default(),
    )
    .map_err(|_| AppError::Auth("Lien de connexion expiré ou invalide".to_string()))?;
    let c = data.claims;
    if c.pur != "oauth_state" || c.provider != provider.as_str() || c.nonce.is_empty() {
        return Err(AppError::Auth("Lien de connexion invalide".to_string()));
    }
    Ok(OAuthState { grade: c.grade })
}

// ---------------------------------------------------------------------

fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

/// Encodage `application/x-www-form-urlencoded` minimal (sans dépendance).
fn urlencoding(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn opt_field(v: &serde_json::Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

fn str_field(v: &serde_json::Value, key: &str) -> Result<String> {
    opt_field(v, key).ok_or_else(|| {
        AppError::Auth(format!("Réponse du provider incomplète (champ `{key}` manquant)"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "test-secret-that-is-long-enough-32+";

    #[test]
    fn state_roundtrip() {
        let p = Provider::Google;
        let s = sign_state(p, Some("4e".to_string()), SECRET).unwrap();
        let v = verify_state(&s, p, SECRET).unwrap();
        assert_eq!(v.grade.as_deref(), Some("4e"));
    }

    #[test]
    fn state_rejects_wrong_provider() {
        let s = sign_state(Provider::Google, None, SECRET).unwrap();
        assert!(verify_state(&s, Provider::Microsoft, SECRET).is_err());
    }

    #[test]
    fn state_rejects_wrong_secret_and_junk() {
        let s = sign_state(Provider::Google, None, SECRET).unwrap();
        assert!(verify_state(&s, Provider::Google, "other-secret-32-chars-long-xxxx").is_err());
        assert!(verify_state("not-a-jwt", Provider::Google, SECRET).is_err());
        // Un JWT de session ne passe pas : le claim `pur` manque.
        let session_like = jsonwebtoken::encode(
            &jsonwebtoken::Header::default(),
            &serde_json::json!({"sub":"u","email":"e","role":"r","exp":9999999999usize,"iat":1usize}),
            &jsonwebtoken::EncodingKey::from_secret(SECRET.as_bytes()),
        )
        .unwrap();
        assert!(verify_state(&session_like, Provider::Google, SECRET).is_err());
    }

    #[test]
    fn urlencode_minimal() {
        assert_eq!(urlencoding("https://a.fr/x y?z=1&b"), "https%3A%2F%2Fa.fr%2Fx%20y%3Fz%3D1%26b");
        assert_eq!(urlencoding("abc-DEF_123.~"), "abc-DEF_123.~");
    }

    #[test]
    fn provider_enablement() {
        let mut cfg = AppConfig::default();
        assert!(!Provider::Google.is_enabled(&cfg));
        assert!(!Provider::Microsoft.is_enabled(&cfg));
        cfg.google_client_id = Some("id".into());
        cfg.google_client_secret = Some("sec".into());
        assert!(Provider::Google.is_enabled(&cfg));
        assert!(Provider::from_str("microsoft") == Some(Provider::Microsoft));
        assert!(Provider::from_str("apple").is_none());
    }
}
