//! Configuration module for ELITERAMA server

use serde::Deserialize;
use std::env;

/// Application configuration structure
#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    /// Server host (default: 127.0.0.1)
    pub host: String,
    /// Server port (default: 8080)
    pub port: u16,
    /// Database connection URL
    pub database_url: String,
    /// JWT secret key for authentication
    pub jwt_secret: String,
    /// Debug mode flag
    pub debug: bool,
    /// Frontend URL for CORS
    pub frontend_url: String,
    /// SRS algorithm parameters
    pub srs_algorithm: String,
    /// Content storage path
    pub content_path: String,
    /// Google OAuth client id (None = provider désactivé)
    pub google_client_id: Option<String>,
    pub google_client_secret: Option<String>,
    /// Microsoft Entra ID OAuth (tenant `common` = comptes perso + pro)
    pub microsoft_client_id: Option<String>,
    pub microsoft_client_secret: Option<String>,
    pub microsoft_tenant: String,
    /// Secret partagé avec Netlify (proxy signé, en-tête X-Nf-Sign). Quand
    /// la signature est valide, l'IP visiteur transmise par Netlify est
    /// fiable et sert au rate limiting. None = vérification désactivée.
    pub proxy_signature_secret: Option<String>,
}

impl AppConfig {
    /// Load configuration from environment variables
    pub fn from_env() -> Result<Self, env::VarError> {
        // Fail closed: production posture unless DEBUG=true is explicit.
        let debug = env::var("DEBUG")
            .unwrap_or_else(|_| "false".to_string())
            .parse()
            .unwrap_or(false);

        let jwt_secret = match env::var("JWT_SECRET") {
            Ok(s) if s.len() >= 32 => s,
            _ if debug => {
                eprintln!(
                    "⚠️  JWT_SECRET absent/trop court — clé de développement utilisée (DEBUG=true)"
                );
                "dev-only-insecure-secret-do-not-deploy".to_string()
            }
            _ => panic!("JWT_SECRET must be set and >= 32 chars in production (DEBUG=false)"),
        };

        Ok(Self {
            host: env::var("HOST").unwrap_or_else(|_| "127.0.0.1".to_string()),
            port: env::var("PORT")
                .unwrap_or_else(|_| "8080".to_string())
                .parse()
                .unwrap_or(8080),
            database_url: env::var("DATABASE_URL")
                .unwrap_or_else(|_| "postgres://postgres:password@localhost/eliterama".to_string()),
            jwt_secret,
            debug,
            frontend_url: env::var("FRONTEND_URL")
                .unwrap_or_else(|_| "http://localhost:3000".to_string()),
            srs_algorithm: env::var("SRS_ALGORITHM")
                .unwrap_or_else(|_| "sm2".to_string()),
            content_path: env::var("CONTENT_PATH")
                .unwrap_or_else(|_| "./eliterama-content".to_string()),
            google_client_id: nonempty("GOOGLE_CLIENT_ID"),
            google_client_secret: nonempty("GOOGLE_CLIENT_SECRET"),
            microsoft_client_id: nonempty("MICROSOFT_CLIENT_ID"),
            microsoft_client_secret: nonempty("MICROSOFT_CLIENT_SECRET"),
            microsoft_tenant: env::var("MICROSOFT_TENANT")
                .unwrap_or_else(|_| "common".to_string()),
            proxy_signature_secret: nonempty("API_SIGNATURE_TOKEN"),
        })
    }
    
    /// Get server address as string (host:port)
    pub fn server_address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
    
    /// Check if running in production mode
    pub fn is_production(&self) -> bool {
        !self.debug
    }
}

/// Variable d'env optionnelle : None si absente ou vide.
fn nonempty(key: &str) -> Option<String> {
    env::var(key).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Default configuration values
impl Default for AppConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 8080,
            database_url: "postgres://postgres:password@localhost/eliterama".to_string(),
            jwt_secret: "your-secret-key-change-in-production".to_string(),
            debug: true,
            frontend_url: "http://localhost:3000".to_string(),
            srs_algorithm: "sm2".to_string(),
            content_path: "./eliterama-content".to_string(),
            google_client_id: None,
            google_client_secret: None,
            microsoft_client_id: None,
            microsoft_client_secret: None,
            microsoft_tenant: "common".to_string(),
            proxy_signature_secret: None,
        }
    }
}