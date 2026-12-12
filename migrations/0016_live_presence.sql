-- Présence en direct : qui est sur le site en ce moment.
-- Created: 2026-11-12
--
-- Une ligne par personne (clé 'u:<user_id>' pour un compte connecté,
-- 'v:<visitor_id>' pour un visiteur anonyme), rafraîchie par le ping des
-- visiteurs, le heartbeat des comptes connectés et chaque page vue.
-- « En ligne » = vue dans les 2 dernières minutes. Seul le hash de l'IP
-- est conservé (géoloc via ip_geo_cache), comme pour les autres événements.
CREATE TABLE IF NOT EXISTS live_presence (
    presence_key VARCHAR(80) PRIMARY KEY,
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    visitor_id VARCHAR(64),
    ip_hash VARCHAR(64),
    path VARCHAR(255),
    device_type VARCHAR(20),
    last_seen_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_live_presence_seen ON live_presence(last_seen_at);
CREATE INDEX IF NOT EXISTS idx_user_sessions_started ON user_sessions(started_at);
