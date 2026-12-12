//! Database module for ELITERAMA server

use sqlx::{postgres::PgPoolOptions, PgPool, Pool, Postgres};
use std::time::Duration;

/// Database connection wrapper
#[derive(Clone, Debug)]
pub struct Database {
    pub pool: Pool<Postgres>,
}

impl Database {
    /// Create a new database connection pool
    pub async fn new(database_url: &str) -> Result<Self, sqlx::Error> {
        let pool = PgPoolOptions::new()
            .max_connections(20)
            .acquire_timeout(Duration::from_secs(30))
            .connect(database_url)
            .await?;
        
        // Run migrations if needed
        Self::run_migrations(&pool).await?;
        
        Ok(Self { pool })
    }
    
    /// Run database migrations
    async fn run_migrations(pool: &PgPool) -> Result<(), sqlx::Error> {
        sqlx::raw_sql(include_str!("../migrations/0001_initial_schema.sql"))
            .execute(pool)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0002_auth_tokens.sql"))
            .execute(pool)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0003_module_track_content.sql"))
            .execute(pool)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0004_unique_codes.sql"))
            .execute(pool)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0005_module_media.sql"))
            .execute(pool)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0006_exams.sql"))
            .execute(pool)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0007_admin_analytics.sql"))
            .execute(pool)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0008_admin_plans_messages.sql"))
            .execute(pool)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0009_growth_analytics.sql"))
            .execute(pool)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0010_geo_analytics.sql"))
            .execute(pool)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0011_sessions_geo.sql"))
            .execute(pool)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0012_user_prefs_avatar.sql"))
            .execute(pool)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0013_progress_completion_not_null.sql"))
            .execute(pool)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0014_oauth_accounts.sql"))
            .execute(pool)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0015_geo_proxy_ips.sql"))
            .execute(pool)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0016_live_presence.sql"))
            .execute(pool)
            .await?;
        sqlx::raw_sql(include_str!("../migrations/0017_geo_source.sql"))
            .execute(pool)
            .await?;

        Ok(())
    }
    
    /// Get a reference to the connection pool
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

