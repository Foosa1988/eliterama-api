-- Avatar + préférences utilisateur (thème, langue, notifications).
-- Created: 2026-11-12
--
-- avatar_url stocke un data URI (image/jpeg;base64) — l'image est
-- redimensionnée côté client (~256px) avant envoi ; pas de stockage
-- fichier nécessaire (le conteneur n'a pas de disque persistant).
ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url TEXT;

-- Préférences UI persistées côté serveur pour suivre l'utilisateur
-- entre appareils : {"theme": "clair|sombre|systeme", "language": "fr|en|es",
--                    "notifications": {"srs": true, "exercises": true, "weekly": true}}
ALTER TABLE users ADD COLUMN IF NOT EXISTS preferences JSONB NOT NULL DEFAULT '{}';
