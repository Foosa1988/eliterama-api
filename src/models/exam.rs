//! Exam models for ELITERAMA (timed official-style papers)

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use chrono::{DateTime, Utc};

/// Exam (epreuve) metadata
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct Exam {
    pub id: Uuid,
    pub exam_code: String,
    pub title: String,
    pub exam_type: String,
    pub subject_id: Uuid,
    pub grade_level: Option<String>,
    pub year: Option<i32>,
    pub session: Option<String>,
    pub duration_minutes: i32,
    pub total_points: f64,
    pub instructions: Option<String>,
    pub track: String,
    pub source_label: Option<String>,
    pub metadata: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// One question/part of an exam paper
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ExamQuestion {
    pub id: Uuid,
    pub exam_id: Uuid,
    pub position: i32,
    pub part_label: Option<String>,
    pub title: Option<String>,
    pub points: f64,
    pub content: String,
    pub solution: Option<String>,
    pub question_type: String,
    pub metadata: Option<serde_json::Value>,
    pub created_at: DateTime<Utc>,
}

/// Exam as listed (with subject name, no solutions)
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ExamListItem {
    pub id: Uuid,
    pub exam_code: String,
    pub title: String,
    pub exam_type: String,
    pub subject_id: Uuid,
    pub subject_name: Option<String>,
    pub grade_level: Option<String>,
    pub year: Option<i32>,
    pub session: Option<String>,
    pub duration_minutes: i32,
    pub total_points: f64,
    pub track: String,
    pub source_label: Option<String>,
    pub question_count: i64,
    pub has_elite_variant: bool,
}

/// Question exposed to the student during the exam (no solution)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExamQuestionPublic {
    pub id: Uuid,
    pub position: i32,
    pub part_label: Option<String>,
    pub title: Option<String>,
    pub points: f64,
    pub content: String,
    pub question_type: String,
    pub interactive: Option<serde_json::Value>,
}

impl From<ExamQuestion> for ExamQuestionPublic {
    fn from(q: ExamQuestion) -> Self {
        let interactive = q
            .metadata
            .as_ref()
            .and_then(|m| m.get("interactive").cloned());
        Self {
            id: q.id,
            position: q.position,
            part_label: q.part_label,
            title: q.title,
            points: q.points,
            content: q.content,
            question_type: q.question_type,
            interactive,
        }
    }
}

/// Full exam detail for the player
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExamDetail {
    #[serde(flatten)]
    pub exam: Exam,
    pub subject_name: Option<String>,
    pub questions: Vec<ExamQuestionPublic>,
}

/// Full correction returned after submission
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExamCorrection {
    #[serde(flatten)]
    pub exam: Exam,
    pub subject_name: Option<String>,
    pub questions: Vec<ExamQuestion>,
    pub attempt_id: Uuid,
    /// Scores/réponses persistés — permet de ré-afficher la copie notée après rechargement.
    pub auto_score: Option<f64>,
    pub self_score: Option<f64>,
    pub answers: Option<serde_json::Value>,
}

/// Exam attempt record
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ExamAttempt {
    pub id: Uuid,
    pub user_id: Uuid,
    pub exam_id: Uuid,
    pub status: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub duration_seconds: Option<i32>,
    pub answers: Option<serde_json::Value>,
    pub auto_score: Option<f64>,
    pub self_score: Option<f64>,
    pub total_points: Option<f64>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Attempt submission
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitExamAttemptRequest {
    pub answers: Option<serde_json::Value>,
    pub auto_score: Option<f64>,
    pub self_score: Option<f64>,
    pub duration_seconds: Option<i32>,
}

/// Self-grading update (after reading the correction)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GradeExamAttemptRequest {
    pub self_score: f64,
}

/// Attempt row joined with exam info for the history view
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ExamAttemptHistoryItem {
    pub id: Uuid,
    pub exam_id: Uuid,
    pub exam_code: String,
    pub title: String,
    pub exam_type: String,
    pub status: String,
    pub auto_score: Option<f64>,
    pub self_score: Option<f64>,
    pub total_points: Option<f64>,
    pub exam_total_points: f64,
    pub duration_seconds: Option<i32>,
    pub finished_at: Option<DateTime<Utc>>,
}
