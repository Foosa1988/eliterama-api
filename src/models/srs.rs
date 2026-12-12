//! Spaced Repetition System (SRS) models for ELITERAMA

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use chrono::{DateTime, Utc};

/// SRS algorithm types
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum SRSAlgorithm {
    SM2,
    FSRS,
    Leitner,
}

impl From<String> for SRSAlgorithm {
    fn from(s: String) -> Self {
        match s.to_lowercase().as_str() {
            "sm2" => SRSAlgorithm::SM2,
            "fsrs" => SRSAlgorithm::FSRS,
            "leitner" => SRSAlgorithm::Leitner,
            _ => SRSAlgorithm::SM2,
        }
    }
}

impl From<SRSAlgorithm> for String {
    fn from(algorithm: SRSAlgorithm) -> Self {
        match algorithm {
            SRSAlgorithm::SM2 => "sm2".to_string(),
            SRSAlgorithm::FSRS => "fsrs".to_string(),
            SRSAlgorithm::Leitner => "leitner".to_string(),
        }
    }
}

/// SRS item types
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum SRSItemType {
    Exercise,
    Concept,
    Formula,
    Proof,
    Vocabulary,
}

impl From<String> for SRSItemType {
    fn from(s: String) -> Self {
        match s.to_lowercase().as_str() {
            "exercise" => SRSItemType::Exercise,
            "concept" => SRSItemType::Concept,
            "formula" => SRSItemType::Formula,
            "proof" => SRSItemType::Proof,
            "vocabulary" => SRSItemType::Vocabulary,
            _ => SRSItemType::Exercise,
        }
    }
}

impl From<SRSItemType> for String {
    fn from(item_type: SRSItemType) -> Self {
        match item_type {
            SRSItemType::Exercise => "exercise".to_string(),
            SRSItemType::Concept => "concept".to_string(),
            SRSItemType::Formula => "formula".to_string(),
            SRSItemType::Proof => "proof".to_string(),
            SRSItemType::Vocabulary => "vocabulary".to_string(),
        }
    }
}

/// SRS item data structure
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct SRSItem {
    pub id: Uuid,
    pub user_id: Uuid,
    pub item_type: String,
    pub item_id: Uuid,
    pub algorithm: String,
    pub ease_factor: f64,
    pub interval: i32,
    pub repetitions: i32,
    pub next_review: DateTime<Utc>,
    pub last_review: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// SRS item creation request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSRSItemRequest {
    pub item_type: String,
    pub item_id: Uuid,
    pub algorithm: Option<String>,
}

/// SRS review request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SRSReviewRequest {
    pub item_id: Uuid,
    pub quality: u8, // 0-5 rating
    pub review_time: Option<DateTime<Utc>>,
}

/// SRS review response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SRSReviewResponse {
    pub item_id: Uuid,
    pub next_review: DateTime<Utc>,
    pub new_interval: i32,
    pub new_ease_factor: f64,
    pub new_repetitions: i32,
    pub quality: u8,
}

/// SRS algorithm parameters for SM2
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SM2Parameters {
    pub initial_ease_factor: f64,
    pub interval_modifier: f64,
    pub minimum_interval: i32,
    pub quality_weights: [f64; 6], // Weights for quality 0-5
}

impl Default for SM2Parameters {
    fn default() -> Self {
        Self {
            initial_ease_factor: 2.5,
            interval_modifier: 1.3,
            minimum_interval: 1,
            quality_weights: [0.0, 0.1, 0.3, 0.6, 1.0, 1.5],
        }
    }
}

/// SRS statistics for a user
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SRSStatistics {
    pub total_items: i64,
    pub due_items: i64,
    pub learned_items: i64,
    pub average_ease_factor: f64,
    pub retention_rate: f64,
    pub next_review_date: Option<DateTime<Utc>>,
    pub by_item_type: Vec<SRSItemTypeStats>,
}

/// Statistics by item type
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SRSItemTypeStats {
    pub item_type: String,
    pub count: i64,
    pub due_count: i64,
    pub average_ease_factor: f64,
}

/// SRS engine trait for different algorithms
pub trait SRSEngine {
    fn calculate_next_review(
        &self,
        current_item: &SRSItem,
        quality: u8,
        review_time: DateTime<Utc>,
    ) -> SRSReviewResponse;
    
    fn initialize_item(
        &self,
        user_id: Uuid,
        item_type: String,
        item_id: Uuid,
        algorithm: String,
    ) -> SRSItem;
}

/// SM2 implementation
pub struct SM2Engine {
    parameters: SM2Parameters,
}

impl SM2Engine {
    pub fn new(parameters: SM2Parameters) -> Self {
        Self { parameters }
    }
    
    pub fn default() -> Self {
        Self::new(SM2Parameters::default())
    }
}

impl SRSEngine for SM2Engine {
    fn calculate_next_review(
        &self,
        current_item: &SRSItem,
        quality: u8,
        review_time: DateTime<Utc>,
    ) -> SRSReviewResponse {
        let quality = quality.min(5);
        
        // Calculate new ease factor
        let mut new_ease_factor = current_item.ease_factor;
        if quality >= 3 {
            new_ease_factor += self.parameters.quality_weights[quality as usize];
        } else {
            new_ease_factor -= self.parameters.quality_weights[quality as usize];
        }
        // Clamp ease factor (plafond > valeur initiale pour récompenser la régularité)
        new_ease_factor = new_ease_factor.max(1.3).min(3.0);
        
        // Calculate new interval
        let new_interval = if quality < 3 {
            self.parameters.minimum_interval
        } else {
            let base_interval = if current_item.repetitions == 0 {
                self.parameters.minimum_interval
            } else if current_item.repetitions == 1 {
                (current_item.interval as f64 * new_ease_factor * self.parameters.interval_modifier) as i32
            } else {
                (current_item.interval as f64 * new_ease_factor) as i32
            };
            base_interval.max(self.parameters.minimum_interval)
        };
        
        // Calculate new repetitions
        let new_repetitions = if quality < 3 {
            0
        } else {
            current_item.repetitions + 1
        };
        
        // Calculate next review date
        let next_review = review_time + chrono::Duration::days(new_interval as i64);
        
        SRSReviewResponse {
            item_id: current_item.id,
            next_review,
            new_interval,
            new_ease_factor,
            new_repetitions,
            quality,
        }
    }
    
    fn initialize_item(
        &self,
        user_id: Uuid,
        item_type: String,
        item_id: Uuid,
        algorithm: String,
    ) -> SRSItem {
        let now = Utc::now();
        let next_review = now + chrono::Duration::days(1);
        
        SRSItem {
            id: Uuid::new_v4(),
            user_id,
            item_type,
            item_id,
            algorithm,
            ease_factor: self.parameters.initial_ease_factor,
            interval: self.parameters.minimum_interval,
            repetitions: 0,
            next_review,
            last_review: now,
            created_at: now,
            updated_at: now,
        }
    }
}