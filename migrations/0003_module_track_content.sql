-- Add track (official/eliterama/bridge) and content to learning modules
-- Created: 2026-11-09

ALTER TABLE learning_modules ADD COLUMN IF NOT EXISTS track VARCHAR(20) DEFAULT 'official';
ALTER TABLE learning_modules ADD COLUMN IF NOT EXISTS content TEXT;

CREATE INDEX IF NOT EXISTS idx_learning_modules_track ON learning_modules(track);
