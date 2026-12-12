//! Error types for ELITERAMA server

use actix_web::{HttpResponse, ResponseError};
use serde_json::json;
use thiserror::Error;

/// Main application error type
#[derive(Error, Debug)]
pub enum AppError {
    /// Database-related errors
    #[error("Database error: {0}")]
    Database(#[from] sqlx::Error),
    
    /// Authentication errors
    #[error("Authentication failed: {0}")]
    Auth(String),
    
    /// Authorization errors
    #[error("Authorization failed: {0}")]
    Authorization(String),
    
    /// Validation errors
    #[error("Validation error: {0}")]
    Validation(String),
    
    /// Not found errors
    #[error("{0} not found")]
    NotFound(String),
    
    /// Internal server errors
    #[error("Internal server error: {0}")]
    Internal(String),
    
    /// Configuration errors
    #[error("Configuration error: {0}")]
    Config(String),
    
    /// JSON serialization/deserialization errors
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    
    /// IO errors
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// Rate limiting errors
    #[error("{0}")]
    RateLimited(String),
}

impl ResponseError for AppError {
    fn error_response(&self) -> HttpResponse {
        let (status, error_message) = match self {
            AppError::Database(_) => (
                actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Database error occurred".to_string(),
            ),
            AppError::Auth(msg) => (
                actix_web::http::StatusCode::UNAUTHORIZED,
                msg.clone(),
            ),
            AppError::Authorization(msg) => (
                actix_web::http::StatusCode::FORBIDDEN,
                msg.clone(),
            ),
            AppError::Validation(msg) => (
                actix_web::http::StatusCode::BAD_REQUEST,
                msg.clone(),
            ),
            AppError::NotFound(msg) => (
                actix_web::http::StatusCode::NOT_FOUND,
                format!("Resource not found: {}", msg),
            ),
            AppError::Internal(msg) => (
                actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
                msg.clone(),
            ),
            AppError::Config(msg) => (
                actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
                msg.clone(),
            ),
            AppError::Json(_) => (
                actix_web::http::StatusCode::BAD_REQUEST,
                "Invalid JSON format".to_string(),
            ),
            AppError::Io(_) => (
                actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
                "IO operation failed".to_string(),
            ),
            AppError::RateLimited(msg) => (
                actix_web::http::StatusCode::TOO_MANY_REQUESTS,
                msg.clone(),
            ),
        };

        // Never leak internal error details (SQL text, constraint names, IO
        // paths) to the client — only 4xx messages are user-facing.
        let body = if status.is_server_error() {
            json!({ "error": true, "message": error_message })
        } else {
            json!({ "error": true, "message": error_message, "details": self.to_string() })
        };
        HttpResponse::build(status).json(body)
    }
}

/// Convenient type alias for Result with AppError
pub type Result<T> = std::result::Result<T, AppError>;