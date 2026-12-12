//! ELITERAMA WebAssembly module
//! Client-side evaluation, SRS calculations, and mathematical proof verification

use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

mod srs;
mod math_evaluator;
mod proof_verifier;

// Ré-export des modules principaux
pub use srs::*;
pub use math_evaluator::*;
pub use proof_verifier::*;

/// Structure de configuration WASM
#[wasm_bindgen]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmConfig {
    /// Algorithme SRS à utiliser
    pub srs_algorithm: String,
    /// Niveau de détail des logs
    pub debug: bool,
    /// Langue par défaut
    pub language: String,
}

#[wasm_bindgen]
impl WasmConfig {
    /// Crée une nouvelle configuration WASM
    #[wasm_bindgen(constructor)]
    pub fn new(srs_algorithm: String, debug: bool, language: String) -> WasmConfig {
        WasmConfig {
            srs_algorithm,
            debug,
            language,
        }
    }
    
    /// Retourne la configuration par défaut
    #[wasm_bindgen(js_name = "defaultConfig")]
    pub fn default_config() -> WasmConfig {
        WasmConfig {
            srs_algorithm: "sm2".to_string(),
            debug: false,
            language: "fr".to_string(),
        }
    }
}

/// Point d'entrée principal du module WASM
#[wasm_bindgen]
pub struct EliteramaWasm {
    config: WasmConfig,
    srs_engine: srs::SrsEngine,
    math_evaluator: math_evaluator::MathEvaluator,
}

#[wasm_bindgen]
impl EliteramaWasm {
    /// Crée une nouvelle instance du module WASM
    #[wasm_bindgen(constructor)]
    pub fn new(config: JsValue) -> Result<EliteramaWasm, JsValue> {
        let config: WasmConfig = config
            .into_serde()
            .map_err(|e| JsValue::from_str(&format!("Failed to parse config: {}", e)))?;
        
        // Initialiser les composants
        let srs_engine = srs::SrsEngine::new(&config.srs_algorithm);
        let math_evaluator = math_evaluator::MathEvaluator::new();
        
        Ok(EliteramaWasm {
            config,
            srs_engine,
            math_evaluator,
        })
    }
    
    /// Évalue une expression mathématique
    #[wasm_bindgen(js_name = "evaluateMath")]
    pub fn evaluate_math(&self, expression: String, expected_result: String) -> Result<JsValue, JsValue> {
        let result = self.math_evaluator.evaluate(&expression, &expected_result)
            .map_err(|e| JsValue::from_str(&format!("Evaluation error: {}", e)))?;
        
        JsValue::from_serde(&result)
            .map_err(|e| JsValue::from_str(&format!("Serialization error: {}", e)))
    }
    
    /// Calcule la prochaine date de révision SRS
    #[wasm_bindgen(js_name = "calculateNextReview")]
    pub fn calculate_next_review(
        &self,
        ease_factor: f64,
        interval: u32,
        repetitions: u32,
        quality: u8,
    ) -> Result<JsValue, JsValue> {
        let review = self.srs_engine.calculate_next_review(
            ease_factor,
            interval,
            repetitions,
            quality,
        );
        
        JsValue::from_serde(&review)
            .map_err(|e| JsValue::from_str(&format!("Serialization error: {}", e)))
    }
    
    /// Vérifie une preuve mathématique
    #[wasm_bindgen(js_name = "verifyProof")]
    pub fn verify_proof(&self, proof_steps: JsValue) -> Result<JsValue, JsValue> {
        let steps: Vec<String> = proof_steps
            .into_serde()
            .map_err(|e| JsValue::from_str(&format!("Failed to parse proof steps: {}", e)))?;
        
        let verification = proof_verifier::verify_proof_steps(&steps)
            .map_err(|e| JsValue::from_str(&format!("Proof verification error: {}", e)))?;
        
        JsValue::from_serde(&verification)
            .map_err(|e| JsValue::from_str(&format!("Serialization error: {}", e)))
    }
    
    /// Génère des exercices mathématiques
    #[wasm_bindgen(js_name = "generateMathExercises")]
    pub fn generate_math_exercises(
        &self,
        topic: String,
        difficulty: u8,
        count: u8,
    ) -> Result<JsValue, JsValue> {
        let exercises = self.math_evaluator.generate_exercises(&topic, difficulty, count)
            .map_err(|e| JsValue::from_str(&format!("Exercise generation error: {}", e)))?;
        
        JsValue::from_serde(&exercises)
            .map_err(|e| JsValue::from_str(&format!("Serialization error: {}", e)))
    }
}

/// Fonction utilitaire pour initialiser le logging WASM
#[wasm_bindgen]
pub fn init_logging() {
    #[cfg(feature = "console_log")]
    {
        use log::Level;
        console_log::init_with_level(Level::Debug).expect("Failed to initialize console logging");
    }
}

/// Fonction de démonstration pour tester le module WASM
#[wasm_bindgen]
pub fn greet(name: &str) -> String {
    format!("Bonjour {} ! Bienvenue sur ELITERAMA WASM.", name)
}

/// Test d'évaluation mathématique simple
#[wasm_bindgen]
pub fn test_evaluation() -> Result<JsValue, JsValue> {
    let test_cases = vec![
        ("2 + 2", "4"),
        ("3 * 5", "15"),
        ("sqrt(16)", "4"),
    ];
    
    let results: Vec<_> = test_cases
        .iter()
        .map(|(expr, expected)| {
            let evaluator = math_evaluator::MathEvaluator::new();
            match evaluator.evaluate(expr, expected) {
                Ok(result) => serde_json::json!({
                    "expression": expr,
                    "expected": expected,
                    "result": result.is_correct,
                    "message": result.message
                }),
                Err(e) => serde_json::json!({
                    "expression": expr,
                    "error": e.to_string()
                }),
            }
        })
        .collect();
    
    JsValue::from_serde(&results)
        .map_err(|e| JsValue::from_str(&format!("Serialization error: {}", e)))
}