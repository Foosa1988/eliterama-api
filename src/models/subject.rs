//! Subject model for ELITERAMA

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use chrono::{DateTime, Utc};

/// Subject data structure
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct Subject {
    pub id: Uuid,
    pub subject_id: String,
    pub name: String,
    pub description: Option<String>,
    pub grade_level: String,
    pub official_curriculum: serde_json::Value,
    pub eliterama_deepening: serde_json::Value,
    pub higher_education_bridge: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

/// Subject creation request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSubjectRequest {
    pub subject_id: String,
    pub name: String,
    pub description: Option<String>,
    pub grade_level: String,
    pub official_curriculum: serde_json::Value,
    pub eliterama_deepening: serde_json::Value,
    pub higher_education_bridge: serde_json::Value,
}

/// Subject update request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateSubjectRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub official_curriculum: Option<serde_json::Value>,
    pub eliterama_deepening: Option<serde_json::Value>,
    pub higher_education_bridge: Option<serde_json::Value>,
}

/// Subject public response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubjectResponse {
    pub id: Uuid,
    pub subject_id: String,
    pub name: String,
    pub description: Option<String>,
    pub grade_level: String,
    pub official_curriculum: serde_json::Value,
    pub eliterama_deepening: serde_json::Value,
    pub higher_education_bridge: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

impl From<Subject> for SubjectResponse {
    fn from(subject: Subject) -> Self {
        Self {
            id: subject.id,
            subject_id: subject.subject_id,
            name: subject.name,
            description: subject.description,
            grade_level: subject.grade_level,
            official_curriculum: subject.official_curriculum,
            eliterama_deepening: subject.eliterama_deepening,
            higher_education_bridge: subject.higher_education_bridge,
            created_at: subject.created_at,
        }
    }
}

/// Subject filter for queries
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubjectFilter {
    pub grade_level: Option<String>,
    pub subject_id: Option<String>,
    pub name: Option<String>,
}

/// Curriculum item structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CurriculumItem {
    pub title: String,
    pub description: String,
    pub topics: Vec<String>,
    pub learning_objectives: Vec<String>,
    pub estimated_hours: u32,
}

/// Subject types (core subjects)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum SubjectType {
    Mathematics,
    PhysicsChemistry,
    SVT,
    English,
    French,
    HistoryGeography,
    Philosophy,
}

impl From<String> for SubjectType {
    fn from(s: String) -> Self {
        match s.to_lowercase().as_str() {
            "mathematics" | "mathématiques" => SubjectType::Mathematics,
            "physics_chemistry" | "physique-chimie" => SubjectType::PhysicsChemistry,
            "svt" | "sciences de la vie et de la terre" => SubjectType::SVT,
            "english" | "anglais" => SubjectType::English,
            "french" | "français" => SubjectType::French,
            "history_geography" | "histoire-géographie" => SubjectType::HistoryGeography,
            "philosophy" | "philosophie" => SubjectType::Philosophy,
            _ => SubjectType::Mathematics,
        }
    }
}

impl From<SubjectType> for String {
    fn from(subject_type: SubjectType) -> Self {
        match subject_type {
            SubjectType::Mathematics => "mathematics".to_string(),
            SubjectType::PhysicsChemistry => "physics_chemistry".to_string(),
            SubjectType::SVT => "svt".to_string(),
            SubjectType::English => "english".to_string(),
            SubjectType::French => "french".to_string(),
            SubjectType::HistoryGeography => "history_geography".to_string(),
            SubjectType::Philosophy => "philosophy".to_string(),
        }
    }
}