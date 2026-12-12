-- Media sourced assets attached to learning modules (images, diagrams, photos).
-- Attribution & licensing preserved for legal reuse (Wikimedia Commons, etc.).
-- Idempotent: safe to run at every backend startup.

CREATE TABLE IF NOT EXISTS module_media (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    module_id       UUID NOT NULL REFERENCES learning_modules(id) ON DELETE CASCADE,
    media_type      VARCHAR(24) NOT NULL DEFAULT 'image',        -- image | svg | animation | video | photo
    title           VARCHAR(255) NOT NULL,
    caption         TEXT,
    url             TEXT NOT NULL,                               -- direct asset URL
    thumbnail_url   TEXT,                                        -- smaller rendition
    source_url      TEXT,                                        -- provenance page (Wikimedia file page…)
    author          VARCHAR(255),
    license         VARCHAR(120),                                -- "CC BY-SA 4.0", "Public domain"…
    attribution     TEXT,                                        -- ready-to-display credit line
    position        INTEGER NOT NULL DEFAULT 0,                  -- ordering inside the module
    section_anchor  VARCHAR(120),                                -- optional Markdown heading to attach to
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_module_media UNIQUE (module_id, url)
);

CREATE INDEX IF NOT EXISTS idx_module_media_module ON module_media(module_id, position);
