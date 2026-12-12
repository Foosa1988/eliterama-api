-- Backfill des NULLs completion (struct Rust exige f64 non-optionnelle)
UPDATE user_progress
SET official_completion = COALESCE(official_completion, 0),
    eliterama_completion = COALESCE(eliterama_completion, 0);

ALTER TABLE user_progress
    ALTER COLUMN official_completion SET DEFAULT 0,
    ALTER COLUMN eliterama_completion SET DEFAULT 0,
    ALTER COLUMN official_completion SET NOT NULL,
    ALTER COLUMN eliterama_completion SET NOT NULL;
