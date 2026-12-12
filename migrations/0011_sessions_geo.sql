-- Geo analytics: ip_hash aussi sur les sessions utilisateur.
-- Created: 2026-11-12
--
-- Le heartbeat (~30 s par utilisateur connecté) alimente user_sessions :
-- y stocker le hash IP permet de localiser les comptes existants dès leur
-- prochaine activité, sans attendre un login ou une navigation.
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS ip_hash VARCHAR(64);

CREATE INDEX IF NOT EXISTS idx_user_sessions_ip ON user_sessions(ip_hash);
