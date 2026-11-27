
-- REP-2: Recurring Report Sender
-- Groups approved reports by area code and telephone number.
-- Excludes incomplete, rejected and merged reports.

BEGIN;

-- Individual eligible report submissions.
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


-- Group eligible reports by area code and telephone number.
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

COMMIT;
