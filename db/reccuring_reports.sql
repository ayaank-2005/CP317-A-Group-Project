--Rep-2: Reccuring Report Sender
CREATE OR REPLACE VIEW reccuring_report_senders AS

SELECT 
  CASE
      WHEN s.value ~ '^\+1[0-9]{10}$'
      THEN SUBSTRING(s.value FROM 3 OR 3)
      ELSE 'Unknown'
  END AS area_code,

s.value AS telephone_number,

COUNT(rs.id) AS report_count

FROM scam_reports as r

JOIN senders AS s 
    ON r.sender_id = s.id

JOIN report_submissions AS rs 
    ON rs.report_id = r.id

WHERE r.status = 'approved'
    AND r.merged_into_id IS NULL
    AND s.sender_type = 'phone' 

GROUP BY area_code, s.value;

-- Individual submissions for fraud specialists.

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
