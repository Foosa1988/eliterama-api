-- Géoloc précise opt-in : provenance d'une géoloc en cache.
-- 'ip'  : résolution automatique de l'adresse IP (approximative, ipwho.is)
-- 'gps' : position navigateur partagée par un utilisateur connecté —
--         exacte, jamais écrasée par la résolution IP automatique.
ALTER TABLE ip_geo_cache
    ADD COLUMN IF NOT EXISTS source VARCHAR(8) NOT NULL DEFAULT 'ip';
