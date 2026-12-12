-- Growth analytics: traffic acquisition (referrer/UTM), page views,
-- signup attribution. Created: 2026-11-13
--
-- Every page view (anonymous visitors included) lands here. The
-- visitor_id is a random id kept in the browser's localStorage and is
-- linked to user_id when the visitor registers/logs in.
CREATE TABLE IF NOT EXISTS page_views (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    visitor_id VARCHAR(64) NOT NULL,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    path VARCHAR(255) NOT NULL,
    referrer TEXT,
    referrer_domain VARCHAR(255),
    utm_source VARCHAR(100),
    utm_medium VARCHAR(100),
    utm_campaign VARCHAR(150),
    device_type VARCHAR(20),          -- mobile | tablet | desktop
    browser VARCHAR(50),
    os VARCHAR(50),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_page_views_created ON page_views(created_at);
CREATE INDEX IF NOT EXISTS idx_page_views_visitor ON page_views(visitor_id);
CREATE INDEX IF NOT EXISTS idx_page_views_user ON page_views(user_id);
CREATE INDEX IF NOT EXISTS idx_page_views_path ON page_views(path);
CREATE INDEX IF NOT EXISTS idx_page_views_refdom ON page_views(referrer_domain);

-- Signup attribution captured at registration (first touch).
ALTER TABLE users ADD COLUMN IF NOT EXISTS acq_source VARCHAR(100);
ALTER TABLE users ADD COLUMN IF NOT EXISTS acq_medium VARCHAR(100);
ALTER TABLE users ADD COLUMN IF NOT EXISTS acq_campaign VARCHAR(150);
ALTER TABLE users ADD COLUMN IF NOT EXISTS acq_referrer VARCHAR(255);
