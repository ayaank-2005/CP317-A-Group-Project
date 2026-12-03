-- ScamShield schema (PostgreSQL 14+)

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;
-- gen_random_uuid()
CREATE EXTENSION IF NOT EXISTS pg_trgm;
-- fuzzy sender / keyword search / helps users search for with typos

-- ---------------------------------------------------------------
-- Accounts and roles (public visitors are anonymous and have no row)
-- ---------------------------------------------------------------
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid (),
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL, -- argon2id or bcrypt, never plaintext
    role TEXT NOT NULL DEFAULT 'user' CHECK (
        role IN (
            'user',
            'moderator',
            'analyst'
        )
    ),
    preferred_language TEXT NOT NULL DEFAULT 'en', -- UI-2: explanations in user's language
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX uq_users_email ON users (lower(email));

CREATE TABLE scam_categories (
    id SMALLSERIAL PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL
);

INSERT INTO
    scam_categories (code, name)
VALUES ('bank', 'Bank impersonation'),
    ('delivery', 'Fake delivery notice'),
    ('job', 'Job scam'),
    ('government', 'Government / CRA impersonation'),
    ('phishing', 'Phishing'),
    ('romance', 'Romance scam'),
    ('investment', 'Investment scam'),
    ('other', 'Other');

CREATE TABLE senders (
    id BIGSERIAL PRIMARY KEY,
    sender_type TEXT NOT NULL CHECK (
        sender_type IN ('phone', 'domain', 'email')
    ),
    value TEXT NOT NULL, -- normalised: E.164 phone, lowercase domain
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (sender_type, value)
);

CREATE INDEX idx_senders_value_trgm ON senders USING gin (value gin_trgm_ops);

CREATE TABLE scam_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid (),
    category_id SMALLINT NOT NULL REFERENCES scam_categories (id),
    sender_id BIGINT REFERENCES senders (id),
    fingerprint TEXT, -- content hash, groups reports with no sender
    redacted_content TEXT NOT NULL,
    language TEXT NOT NULL DEFAULT 'en',
    -- collecting: waiting for enough similar submissions (UI-3)
    -- pending_review: threshold reached, visible in moderator queue
    status TEXT NOT NULL DEFAULT 'collecting' CHECK (
        status IN (
            'collecting',
            'pending_review',
            'approved',
            'rejected',
            'merged'
        )
    ),
    submission_count INT NOT NULL DEFAULT 0,
    review_threshold INT NOT NULL DEFAULT 5,
    merged_into_id UUID REFERENCES scam_reports (id),
    reviewed_by UUID REFERENCES users (id),
    reviewed_at TIMESTAMPTZ, -- when a moderator approved, rejected or merged it
    approved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    search_vector tsvector GENERATED ALWAYS AS (
        to_tsvector(
            'english',
            coalesce(redacted_content, '')
        )
    ) STORED,
    CHECK (
        status <> 'merged'
        OR merged_into_id IS NOT NULL
    )
);

CREATE INDEX idx_reports_search ON scam_reports USING gin (search_vector);

CREATE INDEX idx_reports_public ON scam_reports (category_id, approved_at DESC)
WHERE
    status = 'approved';

CREATE INDEX idx_reports_queue ON scam_reports (created_at)
WHERE
    status = 'pending_review';
-- Only one open group per sender+category, so new submissions attach to it
CREATE UNIQUE INDEX uq_reports_open_group ON scam_reports (sender_id, category_id)
WHERE
    sender_id IS NOT NULL
    AND status IN (
        'collecting',
        'pending_review'
    );

CREATE TABLE report_submissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid (),
    report_id UUID NOT NULL REFERENCES scam_reports (id) ON DELETE CASCADE,
    submitter_id UUID REFERENCES users (id), -- NULL = anonymous
    redacted_content TEXT NOT NULL,
    redaction_count SMALLINT NOT NULL DEFAULT 0, -- shown as "2 personal details masked"
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_submissions_report ON report_submissions (report_id);

-- UI-6: "My Reports" lists a user's own submissions, newest first
CREATE INDEX idx_submissions_submitter ON report_submissions (submitter_id, created_at DESC)
WHERE
    submitter_id IS NOT NULL;

-- ---------------------------------------------------------------
-- Views: public data and REP-2
-- Only approved reports count.
-- ---------------------------------------------------------------

CREATE VIEW public_reports AS
SELECT
    r.id,
    c.code AS category,
    c.name AS category_name,
    s.sender_type,
    s.value AS sender,
    r.redacted_content,
    r.submission_count,
    COALESCE(r.approved_at, r.created_at) AS approved_at,
    r.language,
    r.search_vector
FROM scam_reports r
JOIN scam_categories c ON c.id = r.category_id
LEFT JOIN senders s ON s.id = r.sender_id
WHERE r.status = 'approved';

CREATE VIEW sender_report_counts AS
SELECT
    s.id AS sender_id,
    s.sender_type,
    s.value,
    count(*) AS report_count
FROM scam_reports r
JOIN senders s ON s.id = r.sender_id
WHERE r.status = 'approved'
GROUP BY s.id, s.sender_type, s.value;


-- ---------------------------------------------------------------
-- REP-2: Recurring Report Sender
-- ---------------------------------------------------------------

-- Retrieve individual eligible report submissions.
CREATE OR REPLACE VIEW recurring_report_details AS

SELECT
    s.value AS telephone_number,
    r.id AS report_id,
    rs.id AS submission_id,
    rs.submitter_id,
    COALESCE(u.email, 'Anonymous') AS submitted_by,
    rs.redacted_content AS description,
    rs.created_at AS submitted_at

FROM scam_reports AS r

JOIN senders AS s
    ON r.sender_id = s.id

JOIN report_submissions AS rs
    ON rs.report_id = r.id

LEFT JOIN users AS u
    ON rs.submitter_id = u.id

WHERE r.status = 'approved'
    AND r.merged_into_id IS NULL
    AND s.sender_type = 'phone';


-- Group reports by area code and telephone number.
CREATE OR REPLACE VIEW recurring_report_senders AS

SELECT
    CASE
        WHEN telephone_number ~ '^\+1[0-9]{10}$'
        THEN SUBSTRING(telephone_number FROM 3 FOR 3)
        ELSE 'Unknown'
    END AS area_code,

    telephone_number,

    COUNT(*) AS report_count

FROM recurring_report_details

GROUP BY area_code, telephone_number;

-- ---------------------------------------------------------------
-- MOD-1 moderation decisions
-- ---------------------------------------------------------------

CREATE TABLE IF NOT EXISTS moderation_decisions (
    id BIGSERIAL PRIMARY KEY,
    report_id UUID NOT NULL REFERENCES scam_reports (id),
    moderator TEXT NOT NULL CHECK (char_length(moderator) BETWEEN 2 AND 60),
    decision TEXT NOT NULL CHECK (decision IN ('approved', 'rejected', 'merged')),
    merged_into_id UUID REFERENCES scam_reports (id),
    reason TEXT,
    decided_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (decision <> 'merged' OR merged_into_id IS NOT NULL),
    CHECK (decision = 'merged' OR merged_into_id IS NULL),
    CHECK (reason IS NULL OR char_length(reason) <= 500)
);

CREATE INDEX IF NOT EXISTS idx_decisions_report
ON moderation_decisions (report_id);

CREATE INDEX IF NOT EXISTS idx_decisions_time
ON moderation_decisions (decided_at DESC, id DESC);

CREATE OR REPLACE FUNCTION moderation_decisions_readonly()
RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'moderation_decisions is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_decisions_readonly ON moderation_decisions;

CREATE TRIGGER trg_decisions_readonly
    BEFORE UPDATE OR DELETE ON moderation_decisions
    FOR EACH ROW EXECUTE FUNCTION moderation_decisions_readonly();
COMMIT;

