-- Comptes OAuth (Google, Microsoft) liés aux utilisateurs
-- Created: 2026-11-12
--
-- Un utilisateur peut lier plusieurs identités externes à son compte.
-- La clé (provider, provider_sub) est unique : c'est elle qui identifie
-- la connexion sociale au login, indépendamment de l'email (qui peut
-- changer côté provider). Le fallback par email vérifié est géré dans
-- le code applicatif.
CREATE TABLE IF NOT EXISTS user_oauth_accounts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider VARCHAR(30) NOT NULL,              -- 'google' | 'microsoft'
    provider_sub VARCHAR(255) NOT NULL,         -- `sub` OIDC / id Graph
    email VARCHAR(255),                         -- email renvoyé par le provider
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (provider, provider_sub)
);

CREATE INDEX IF NOT EXISTS idx_user_oauth_accounts_user ON user_oauth_accounts(user_id);
