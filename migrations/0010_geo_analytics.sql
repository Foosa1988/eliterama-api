-- Geo analytics: origine géographique des connexions et inscriptions.
-- Created: 2026-11-23
--
-- Confidentialité : l'IP brute n'est jamais stockée. Les événements
-- (auth_events, page_views) retiennent un hash SHA-256 salé de l'IP, et la
-- table ip_geo_cache associe ce hash à une géolocalisation approximative
-- (pays, région, ville, département FR) fournie par ipwho.is et
-- geo.api.gouv.fr. Un même utilisateur sur une même IP n'est géolocalisé
-- qu'une fois par mois (cache 30 j).
CREATE TABLE IF NOT EXISTS ip_geo_cache (
    ip_hash VARCHAR(64) PRIMARY KEY,
    country_code VARCHAR(2),
    country_name VARCHAR(100),
    region_name VARCHAR(120),
    city VARCHAR(120),
    latitude DOUBLE PRECISION,
    longitude DOUBLE PRECISION,
    dept_code VARCHAR(3),             -- département FR (01..95, 2A, 2B, 971..976)
    dept_name VARCHAR(80),
    resolved_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

ALTER TABLE auth_events ADD COLUMN IF NOT EXISTS ip_hash VARCHAR(64);
ALTER TABLE page_views ADD COLUMN IF NOT EXISTS ip_hash VARCHAR(64);

CREATE INDEX IF NOT EXISTS idx_auth_events_ip ON auth_events(ip_hash);
CREATE INDEX IF NOT EXISTS idx_page_views_ip ON page_views(ip_hash);
