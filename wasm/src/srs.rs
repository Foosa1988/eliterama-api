//! SRS (Spaced Repetition System) engine for WebAssembly

use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

/// SRS algorithm types
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SrsAlgorithm {
    SM2,
    FSRS,
    Leitner,
}

/// SRS review quality (0-5)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewQuality(pub u8);

impl ReviewQuality {
    pub fn new(quality: u8) -> Result<Self, String> {
        if quality <= 5 {
            Ok(Self(quality))
        } else {
            Err("Quality must be between 0 and 5".to_string())
        }
    }
}

/// SRS item state
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SrsItemState {
    pub ease_factor: f64,
    pub interval: u32,
    pub repetitions: u32,
    pub last_review: f64, // Unix timestamp
    pub next_review: f64, // Unix timestamp
}

/// SRS review result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SrsReviewResult {
    pub new_ease_factor: f64,
    pub new_interval: u32,
    pub new_repetitions: u32,
    pub next_review: f64,
    pub quality: u8,
}

/// SRS engine implementation
#[wasm_bindgen]
pub struct SrsEngine {
    algorithm: SrsAlgorithm,
}

#[wasm_bindgen]
impl SrsEngine {
    /// Create a new SRS engine with the specified algorithm
    #[wasm_bindgen(constructor)]
    pub fn new(algorithm: &str) -> SrsEngine {
        let algo = match algorithm.to_lowercase().as_str() {
            "fsrs" => SrsAlgorithm::FSRS,
            "leitner" => SrsAlgorithm::Leitner,
            _ => SrsAlgorithm::SM2, // Default to SM2
        };
        
        SrsEngine {
            algorithm: algo,
        }
    }
    
    /// Calculate next review using SM2 algorithm
    pub fn calculate_next_review(
        &self,
        ease_factor: f64,
        interval: u32,
        repetitions: u32,
        quality: u8,
    ) -> SrsReviewResult {
        // Clamp quality to 0-5
        let quality = quality.min(5);
        
        let mut new_ease_factor = ease_factor;
        let mut new_interval;
        let mut new_repetitions;
        
        // SM2 algorithm implementation
        if quality >= 3 {
            new_ease_factor += 0.1 - (5.0 - quality as f64) * (0.08 + (5.0 - quality as f64) * 0.02);
            new_interval = if repetitions == 0 {
                1
            } else if repetitions == 1 {
                6
            } else {
                (interval as f64 * new_ease_factor).ceil() as u32
            };
            new_repetitions = repetitions + 1;
        } else {
            new_ease_factor = (new_ease_factor - 0.2).max(1.3);
            new_interval = 1;
            new_repetitions = 0;
        }
        
        // Clamp ease factor
        new_ease_factor = new_ease_factor.max(1.3).min(2.5);
        
        // Calculate next review timestamp (current time + interval days)
        let now_js = js_sys::Date::now() / 1000.0; // Convert to seconds
        let next_review = now_js + (new_interval as f64 * 86400.0); // Interval in seconds
        
        SrsReviewResult {
            new_ease_factor,
            new_interval,
            new_repetitions,
            next_review,
            quality,
        }
    }
    
    /// Initialize a new SRS item
    pub fn initialize_item(&self) -> SrsItemState {
        let now = js_sys::Date::now() / 1000.0;
        
        SrsItemState {
            ease_factor: 2.5,
            interval: 1,
            repetitions: 0,
            last_review: now,
            next_review: now + 86400.0, // 1 day in seconds
        }
    }
    
    /// Get due items count based on current time
    pub fn get_due_items_count(&self, items: JsValue) -> Result<u32, JsValue> {
        let items: Vec<SrsItemState> = items
            .into_serde()
            .map_err(|e| JsValue::from_str(&format!("Failed to parse items: {}", e)))?;
        
        let now = js_sys::Date::now() / 1000.0;
        let due_count = items.iter()
            .filter(|item| item.next_review <= now)
            .count();
        
        Ok(due_count as u32)
    }
    
    /// Get algorithm name
    #[wasm_bindgen(js_name = "getAlgorithm")]
    pub fn get_algorithm(&self) -> String {
        match self.algorithm {
            SrsAlgorithm::SM2 => "SM2".to_string(),
            SrsAlgorithm::FSRS => "FSRS".to_string(),
            SrsAlgorithm::Leitner => "Leitner".to_string(),
        }
    }
}

/// Calculate retention rate from SRS statistics
#[wasm_bindgen]
pub fn calculate_retention_rate(
    total_reviews: u32,
    successful_reviews: u32,
    failed_reviews: u32,
) -> f64 {
    if total_reviews == 0 {
        return 0.0;
    }
    
    (successful_reviews as f64) / (total_reviews as f64) * 100.0
}

/// Estimate time to mastery based on SRS intervals
#[wasm_bindgen]
pub fn estimate_time_to_mastery(
    current_interval: u32,
    target_interval: u32,
    learning_rate: f64,
) -> f64 {
    if current_interval >= target_interval {
        return 0.0;
    }
    
    // Simple exponential growth model
    let days_needed = (target_interval as f64 / current_interval as f64).log2() / learning_rate.log2();
    days_needed.max(0.0)
}

/// Test SRS calculations
#[wasm_bindgen]
pub fn test_srs_calculations() -> Result<JsValue, JsValue> {
    let engine = SrsEngine::new("sm2");
    
    let test_cases = vec![
        (2.5, 1, 0, 5), // Perfect recall on first review
        (2.5, 1, 0, 3), // Good recall
        (2.5, 1, 0, 1), // Poor recall
    ];
    
    let results: Vec<_> = test_cases
        .iter()
        .map(|(ef, iv, rep, qual)| {
            let result = engine.calculate_next_review(*ef, *iv, *rep, *qual);
            serde_json::json!({
                "initial": { "ease_factor": ef, "interval": iv, "repetitions": rep, "quality": qual },
                "result": result
            })
        })
        .collect();
    
    JsValue::from_serde(&results)
        .map_err(|e| JsValue::from_str(&format!("Serialization error: {}", e)))
}