// SQL for the analytics dashboard
package analytics

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

const topSendersLimit = 10

const (
	sqlCategories = `SELECT c.code, c.name, count(s.id)::int
		FROM report_submissions s
		JOIN scam_reports r ON r.id = s.report_id
		JOIN scam_categories c ON c.id = r.category_id
		WHERE r.status = 'approved'
		  AND s.created_at >= $1::timestamptz AND s.created_at < $2::timestamptz
		GROUP BY c.id, c.code, c.name
		ORDER BY count(s.id) DESC, c.name`

	sqlTrend = `SELECT to_char(d.day, 'YYYY-MM-DD'), coalesce(t.n, 0)::int
		FROM generate_series(($1::timestamptz AT TIME ZONE 'UTC')::date, (($2::timestamptz AT TIME ZONE 'UTC')::date - 1), interval '1 day') AS d(day)
		LEFT JOIN (
			SELECT (s.created_at AT TIME ZONE 'UTC')::date AS day, count(*) AS n
			FROM report_submissions s
			JOIN scam_reports r ON r.id = s.report_id
			WHERE r.status = 'approved'
			  AND s.created_at >= $1::timestamptz AND s.created_at < $2::timestamptz
			GROUP BY 1
		) t ON t.day = d.day::date
		ORDER BY d.day`

	sqlSenders = `SELECT sd.value, count(s.id)::int
		FROM report_submissions s
		JOIN scam_reports r ON r.id = s.report_id
		JOIN senders sd ON sd.id = r.sender_id
		WHERE r.status = 'approved'
		  AND sd.sender_type = $1::text
		  AND s.created_at >= $2::timestamptz AND s.created_at < $3::timestamptz
		GROUP BY sd.id, sd.value
		ORDER BY count(s.id) DESC, sd.value
		LIMIT $4::bigint`
)

func Compute(ctx context.Context, db Querier, from, to time.Time) (Stats, error) {
	out, err := ComputeSummary(ctx, db, from, to)
	if err != nil {
		return out, err
	}
	if out.TopDomains, err = topSenders(ctx, db, "domain", from, to); err != nil {
		return out, err
	}
	if out.TopPhones, err = topSenders(ctx, db, "phone", from, to); err != nil {
		return out, err
	}
	return out, nil
}

// ComputeSummary reads category and daily counts without fetching sender details.
func ComputeSummary(ctx context.Context, db Querier, from, to time.Time) (Stats, error) {
	var out Stats

	rows, err := db.Query(ctx, sqlCategories, from, to)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var c CategoryStat
		if err := rows.Scan(&c.Code, &c.Name, &c.Reports); err != nil {
			rows.Close()
			return out, err
		}
		out.Categories = append(out.Categories, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}

	rows, err = db.Query(ctx, sqlTrend, from, to)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var p TrendPoint
		if err := rows.Scan(&p.Date, &p.Reports); err != nil {
			rows.Close()
			return out, err
		}
		out.Trend = append(out.Trend, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return out, err
	}

	return out, nil
}

func topSenders(ctx context.Context, db Querier, senderType string, from, to time.Time) ([]SenderStat, error) {
	rows, err := db.Query(ctx, sqlSenders, senderType, from, to, topSendersLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []SenderStat
	for rows.Next() {
		var st SenderStat
		if err := rows.Scan(&st.Value, &st.Reports); err != nil {
			return nil, err
		}
		list = append(list, st)
	}
	return list, rows.Err()
}
