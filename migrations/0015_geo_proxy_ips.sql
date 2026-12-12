-- Geo analytics: exclusion des IPs de proxy (nœuds Netlify).
-- Created: 2026-11-12
--
-- Le front Netlify proxifie /api/* vers Railway : jusqu'ici l'IP
-- géolocalisée était celle du nœud Netlify (ex. Francfort) et non celle du
-- visiteur. Le backend lit désormais X-Nf-Client-Connection-Ip et marque
-- les IPs de nœuds proxy (is_proxy) : leur géoloc est effacée et jamais
-- re-résolue, ce qui retire des statistiques les événements historiques
-- attribués à tort à la ville du proxy.
ALTER TABLE ip_geo_cache ADD COLUMN IF NOT EXISTS is_proxy BOOLEAN NOT NULL DEFAULT FALSE;
