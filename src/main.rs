//! ELITERAMA Core Server - Main entry point
//!
//! High-performance academic excellence platform backend

mod config;
mod database;
mod errors;
mod models;
mod oauth;
mod routes;
mod utils;

use actix_web::{web, App, HttpServer};
use config::AppConfig;
use database::Database;
use std::sync::Arc;

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // Load .env file if present
    let _ = dotenv::dotenv();

    // Initialize logging
    env_logger::init_from_env(env_logger::Env::new().default_filter_or("info"));

    log::info!("🚀 Starting ELITERAMA Core Server v{}", env!("CARGO_PKG_VERSION"));

    // Load configuration
    let config = AppConfig::from_env()
        .expect("Failed to load configuration");

    log::info!("📋 Configuration loaded: {} mode", if config.debug { "debug" } else { "production" });

    // Initialize database connection pool
    let db_pool = Database::new(&config.database_url)
        .await
        .expect("Failed to create database pool");

    log::info!("🗄️  Database connection pool initialized");

    let host = config.host.clone();
    let port = config.port;
    let frontend_url = config.frontend_url.clone();
    let debug = config.debug;

    // Create shared application state
    let app_state = web::Data::new(AppState {
        config: Arc::new(config),
        db: db_pool,
    });

    // Start HTTP server
    log::info!("🌐 Starting server on {}:{}", host, port);

    HttpServer::new(move || {
        // CORS: only the real frontends may call this API from a browser.
        let mut cors = actix_cors::Cors::default()
            .allowed_origin(frontend_url.as_str())
            .allowed_origin("https://eliterama.fr")
            .allowed_origin("https://www.eliterama.fr")
            .allowed_origin("https://eliterama.netlify.app")
            .allowed_methods(vec!["GET", "POST", "PUT", "DELETE", "OPTIONS"])
            .allowed_headers(vec![
                actix_web::http::header::AUTHORIZATION,
                actix_web::http::header::CONTENT_TYPE,
            ])
            .max_age(3600);
        if debug {
            cors = cors
                .allowed_origin("http://localhost:3000")
                .allowed_origin("http://127.0.0.1:3000")
                .allowed_origin("http://localhost:5173");
        }

        App::new()
            .app_data(app_state.clone())
            .configure(routes::configure)
            .wrap(actix_web::middleware::Logger::default())
            .wrap(cors)
    })
    .bind((host.as_str(), port))?
    .run()
    .await
}

/// Application state shared across all handlers
#[derive(Debug, Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub db: Database,
}
