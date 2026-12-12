-- Dedupe + unique constraints on business codes (idempotent seeding)
-- Created: 2026-11-09

DELETE FROM learning_modules a USING learning_modules b
WHERE a.id > b.id
  AND a.subject_id = b.subject_id
  AND a.module_code = b.module_code;

DELETE FROM exercises a USING exercises b
WHERE a.id > b.id
  AND a.module_id = b.module_id
  AND a.exercise_code = b.exercise_code;

CREATE UNIQUE INDEX IF NOT EXISTS uq_learning_modules_code
    ON learning_modules(subject_id, module_code);

CREATE UNIQUE INDEX IF NOT EXISTS uq_exercises_code
    ON exercises(module_id, exercise_code);
