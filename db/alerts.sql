-- Scam alerts (UI-5-T1). Run once after db/ScamShield_db.sql:
--     psql -d scamshield -v ON_ERROR_STOP=1 -f db/alerts.sql
-- Safe to re-run.
--
-- The trigger at the bottom adds an alert for each matching user when a report's status changes
-- to 'approved' (same transaction as the approval). Rows inserted as already approved, like the
-- seed data, don't fire it. Alerts don't copy report text; the page reads it from public_reports.
--
-- A user matches if the report's category is one of their topics, or one of their keywords is in
-- the report text (phraseto_tsquery, so case and plurals are handled) or in the sender value.
-- Nothing is back-filled for reports approved before the settings were saved.

BEGIN;

CREATE TABLE IF NOT EXISTS alert_preferences (
    user_id    UUID        PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    enabled    BOOLEAN     NOT NULL DEFAULT true,
    topics     SMALLINT[]  NOT NULL DEFAULT '{}',   -- scam_categories.id values
    keywords   TEXT[]      NOT NULL DEFAULT '{}',   -- cleaned by the server: 2-40 characters each
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (cardinality(topics)   <= 20),
    CHECK (cardinality(keywords) <= 10)
);

CREATE TABLE IF NOT EXISTS alerts (
    id               BIGSERIAL   PRIMARY KEY,
    user_id          UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    report_id        UUID        NOT NULL REFERENCES scam_reports (id) ON DELETE CASCADE,
    matched_topic    BOOLEAN     NOT NULL,
    matched_keywords TEXT[]      NOT NULL DEFAULT '{}',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    read_at          TIMESTAMPTZ,
    CHECK (matched_topic OR cardinality(matched_keywords) > 0),
    UNIQUE (user_id, report_id)                     -- one alert per user per report
);

CREATE INDEX IF NOT EXISTS idx_alerts_user   ON alerts (user_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_unread ON alerts (user_id) WHERE read_at IS NULL;

-- report changes to approved -> alert every matching user
CREATE OR REPLACE FUNCTION create_scam_alerts() RETURNS trigger AS $$
DECLARE
    v_sender TEXT;
BEGIN
    IF NEW.status IS DISTINCT FROM 'approved' THEN   -- the WHEN clause checks this too
        RETURN NULL;
    END IF;

    SELECT lower(value) INTO v_sender FROM senders WHERE id = NEW.sender_id;

    INSERT INTO alerts (user_id, report_id, matched_topic, matched_keywords)
    SELECT p.user_id, NEW.id, m.topic, m.kws
    FROM alert_preferences p
    CROSS JOIN LATERAL (
        SELECT NEW.category_id = ANY (p.topics) AS topic,
               ARRAY(SELECT k
                     FROM unnest(p.keywords) AS k
                     WHERE NEW.search_vector @@ phraseto_tsquery('english', k)
                        OR (v_sender IS NOT NULL AND strpos(v_sender, lower(k)) > 0)) AS kws
    ) m
    WHERE p.enabled
      AND (m.topic OR cardinality(m.kws) > 0)
    ON CONFLICT (user_id, report_id) DO NOTHING;

    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_scam_alerts ON scam_reports;
CREATE TRIGGER trg_scam_alerts
    AFTER UPDATE OF status ON scam_reports
    FOR EACH ROW
    WHEN (NEW.status = 'approved' AND OLD.status IS DISTINCT FROM 'approved')
    EXECUTE FUNCTION create_scam_alerts();

COMMIT;
