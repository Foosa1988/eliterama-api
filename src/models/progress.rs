//! User progress model for ELITERAMA

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use chrono::{DateTime, Utc};

/// User progress data structure
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct UserProgress {
    pub id: Uuid,
    pub user_id: Uuid,
    pub subject_id: Uuid,
    pub module_id: Uuid,
    pub completion_percentage: f64,
    pub official_completion: f64,
    pub eliterama_completion: f64,
    pub last_accessed: DateTime<Utc>,
    pub mastery_level: String,
    pub next_recommended_module: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Progress update request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateProgressRequest {
    pub subject_id: Uuid,
    pub module_id: Uuid,
    pub completion_percentage: Option<f64>,
    pub official_completion: Option<f64>,
    pub eliterama_completion: Option<f64>,
    pub mastery_level: Option<String>,
}

/// Progress dashboard response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressDashboard {
    pub overall_completion: f64,
    pub official_completion: f64,
    pub eliterama_completion: f64,
    pub subjects_progress: Vec<SubjectProgress>,
    pub next_recommended_module: Option<Uuid>,
    pub mastery_level: String,
    pub weekly_activity: Vec<DayActivity>,
    pub streak_days: i64,
}

/// Activité d'un jour (7 derniers jours)
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct DayActivity {
    pub day: String,
    pub minutes: i64,
    pub completed: i64,
}

/// Subject-level progress summary
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct SubjectProgress {
    pub subject_id: Uuid,
    pub subject_name: String,
    pub completion_percentage: f64,
    pub official_completion: f64,
    pub eliterama_completion: f64,
    pub mastery_level: String,
    pub total_exercises: i64,
    pub completed_exercises: i64,
    pub average_score: f64,
}
