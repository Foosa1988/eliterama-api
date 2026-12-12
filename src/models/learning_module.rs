//! Learning module model for ELITERAMA

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use chrono::{DateTime, Utc};

/// Learning module data structure
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct LearningModule {
    pub id: Uuid,
    pub subject_id: Uuid,
    pub module_code: String,
    pub title: String,
    pub description: Option<String>,
    pub content_type: String,
    pub track: String,
    pub difficulty_level: i32,
    pub estimated_hours: i32,
    pub prerequisites: Option<serde_json::Value>,
    pub learning_objectives: Option<serde_json::Value>,
    pub content_path: Option<String>,
    pub content: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Learning module creation request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateLearningModuleRequest {
    pub subject_id: Uuid,
    pub module_code: String,
    pub title: String,
    pub description: Option<String>,
    pub content_type: String,
    pub track: Option<String>,
    pub difficulty_level: i32,
    pub estimated_hours: Option<i32>,
    pub prerequisites: Option<serde_json::Value>,
    pub learning_objectives: Option<serde_json::Value>,
    pub content_path: Option<String>,
    pub content: Option<String>,
}

/// Learning module update request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateLearningModuleRequest {
    pub title: Option<String>,
    pub description: Option<String>,
    pub content_type: Option<String>,
    pub track: Option<String>,
    pub difficulty_level: Option<i32>,
    pub estimated_hours: Option<i32>,
    pub prerequisites: Option<serde_json::Value>,
    pub learning_objectives: Option<serde_json::Value>,
    pub content_path: Option<String>,
    pub content: Option<String>,
}

/// Learning module public response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearningModuleResponse {
    pub id: Uuid,
    pub subject_id: Uuid,
    pub module_code: String,
    pub title: String,
    pub description: Option<String>,
    pub content_type: String,
    pub track: String,
    pub difficulty_level: i32,
    pub estimated_hours: i32,
    pub prerequisites: Option<serde_json::Value>,
    pub learning_objectives: Option<serde_json::Value>,
    pub content_path: Option<String>,
    pub content: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Sourced media asset attached to a module (photo, diagram, animation).
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ModuleMedia {
    pub id: Uuid,
    pub module_id: Uuid,
    pub media_type: String,
    pub title: String,
    pub caption: Option<String>,
    pub url: String,
    pub thumbnail_url: Option<String>,
    pub source_url: Option<String>,
    pub author: Option<String>,
    pub license: Option<String>,
    pub attribution: Option<String>,
    pub position: i32,
    pub section_anchor: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Request body to attach a media item to a module.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertModuleMediaRequest {
    pub media_type: Option<String>,
    pub title: String,
    pub caption: Option<String>,
    pub url: String,
    pub thumbnail_url: Option<String>,
    pub source_url: Option<String>,
    pub author: Option<String>,
    pub license: Option<String>,
    pub attribution: Option<String>,
    pub position: Option<i32>,
    pub section_anchor: Option<String>,
}

impl From<LearningModule> for LearningModuleResponse {
    fn from(module: LearningModule) -> Self {
        Self {
            id: module.id,
            subject_id: module.subject_id,
            module_code: module.module_code,
            title: module.title,
            description: module.description,
            content_type: module.content_type,
            track: module.track,
            difficulty_level: module.difficulty_level,
            estimated_hours: module.estimated_hours,
            prerequisites: module.prerequisites,
            learning_objectives: module.learning_objectives,
            content_path: module.content_path,
            content: module.content,
            created_at: module.created_at,
            updated_at: module.updated_at,
        }
    }
}
