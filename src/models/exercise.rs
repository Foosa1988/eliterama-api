//! Exercise models for ELITERAMA

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use chrono::{DateTime, Utc};

/// Exercise data structure
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct Exercise {
    pub id: Uuid,
    pub module_id: Uuid,
    pub exercise_code: String,
    pub title: String,
    pub description: Option<String>,
    pub exercise_type: String,
    pub difficulty_level: i32,
    pub content: String,
    pub solution: Option<String>,
    pub hint: Option<String>,
    pub metadata: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Exercise creation request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateExerciseRequest {
    pub module_id: Uuid,
    pub exercise_code: String,
    pub title: String,
    pub description: Option<String>,
    pub exercise_type: String,
    pub difficulty_level: i32,
    pub content: String,
    pub solution: Option<String>,
    pub hint: Option<String>,
    pub metadata: Option<serde_json::Value>,
}

/// Exercise update request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateExerciseRequest {
    pub title: Option<String>,
    pub description: Option<String>,
    pub exercise_type: Option<String>,
    pub difficulty_level: Option<i32>,
    pub content: Option<String>,
    pub solution: Option<String>,
    pub hint: Option<String>,
    pub metadata: Option<serde_json::Value>,
}

/// Exercise attempt submission request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitAttemptRequest {
    pub attempt_content: Option<String>,
    pub score: Option<f64>,
    pub is_correct: Option<bool>,
    pub feedback: Option<String>,
    pub time_spent_seconds: Option<i32>,
}

/// Exercise attempt record
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ExerciseAttempt {
    pub id: Uuid,
    pub user_id: Uuid,
    pub exercise_id: Uuid,
    pub attempt_content: Option<String>,
    pub score: Option<f64>,
    pub feedback: Option<String>,
    pub is_correct: Option<bool>,
    pub time_spent_seconds: Option<i32>,
    pub created_at: DateTime<Utc>,
}

/// Attempt enriched with exercise/subject names (dashboard "Activité récente")
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct AttemptListItem {
    pub exercise_id: Uuid,
    pub is_correct: Option<bool>,
    pub score: Option<f64>,
    pub time_spent_seconds: Option<i32>,
    pub created_at: DateTime<Utc>,
    pub exercise_title: String,
    pub subject_name: String,
}

/// Exercise public response (hides solution by default)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExerciseResponse {
    pub id: Uuid,
    pub module_id: Uuid,
    pub exercise_code: String,
    pub title: String,
    pub description: Option<String>,
    pub exercise_type: String,
    pub difficulty_level: i32,
    pub content: String,
    pub hint: Option<String>,
    pub has_solution: bool,
    pub is_interactive: bool,
    pub source: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl From<Exercise> for ExerciseResponse {
    fn from(exercise: Exercise) -> Self {
        let meta = exercise.metadata.as_ref();
        Self {
            is_interactive: meta.and_then(|m| m.get("interactive")).is_some(),
            source: meta
                .and_then(|m| m.get("source"))
                .and_then(|s| s.as_str())
                .map(String::from),
            id: exercise.id,
            module_id: exercise.module_id,
            exercise_code: exercise.exercise_code,
            title: exercise.title,
            description: exercise.description,
            exercise_type: exercise.exercise_type,
            difficulty_level: exercise.difficulty_level,
            content: exercise.content,
            hint: exercise.hint,
            has_solution: exercise.solution.is_some(),
            created_at: exercise.created_at,
        }
    }
}
