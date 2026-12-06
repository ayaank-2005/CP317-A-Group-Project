package server

import (
	"context"
	"encoding/csv"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestAnalyticsExport(t *testing.T) {
	srv, db := newTestServerWithDB(t)
	_, err := db.Exec(context.Background(), `
		WITH reports AS (
			INSERT INTO scam_reports (category_id, status, redacted_content)
			SELECT c.id, fixtures.status, fixtures.content
			FROM (VALUES
				('bank', 'approved', 'Recent approved narrative'),
				('delivery', 'approved', 'Older approved narrative'),
				('job', 'pending_review', 'Pending narrative'),
				('phishing', 'rejected', 'Rejected narrative'),
				('other', 'collecting', 'Collecting narrative')
			) AS fixtures(category, status, content)
			JOIN scam_categories c ON c.code = fixtures.category
			RETURNING id, redacted_content
		)
		INSERT INTO report_submissions (report_id, submitter_id, redacted_content, created_at)
		SELECT r.id, u.id, r.redacted_content,
			now() - CASE WHEN r.redacted_content = 'Older approved narrative' THEN interval '14 days' ELSE interval '0 days' END
		FROM reports r CROSS JOIN users u WHERE u.role = 'analyst'`)
	if err != nil {
		t.Fatal(err)
	}

	const path = "/api/analytics/export"
	for _, account := range []struct {
		email string
		want  int
	}{
		{"", http.StatusUnauthorized},
		{"alice@example.com", http.StatusForbidden},
		{"mod@example.com", http.StatusForbidden},
	} {
		c := newClient(t, srv)
		if account.email != "" {
			c.login(account.email)
		}
		if got := c.do("GET", path, nil, nil); got != account.want {
			t.Errorf("export as %q: status %d, want %d", account.email, got, account.want)
		}
	}

	c := newClient(t, srv)
	c.login("analyst@example.com")
	if got := c.do("GET", path+"?period=invalid", nil, nil); got != http.StatusBadRequest {
		t.Fatalf("invalid period: status %d", got)
	}

	for _, period := range []struct {
		key        string
		days       int
		categories []string
	}{
		{"week", 7, []string{"bank"}},
		{"month", 30, []string{"bank", "delivery"}},
	} {
		response, err := c.c.Get(srv.URL + path + "?period=" + period.key)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK ||
			response.Header.Get("Content-Type") != "text/csv; charset=utf-8" ||
			response.Header.Get("Content-Disposition") != `attachment; filename="scam-analytics-`+period.key+`.csv"` ||
			response.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: status %d, headers %v, body %s", period.key, response.StatusCode, response.Header, body)
		}
		if strings.Contains(string(body), "analyst@example.com") || strings.Contains(string(body), "narrative") {
			t.Fatalf("export contains account or report details: %s", body)
		}
		rows, err := csv.NewReader(strings.NewReader(string(body))).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 2+len(period.categories)+period.days {
			t.Fatalf("%s: unexpected row count %d", period.key, len(rows))
		}
		if total := rows[1][6]; total != strconv.Itoa(len(period.categories)) {
			t.Errorf("%s: unexpected total %s", period.key, total)
		}
		var categoryCodes []string
		var dailyTotal int
		for _, row := range rows[2:] {
			if row[2] == "category" {
				categoryCodes = append(categoryCodes, row[4])
			}
			if row[2] == "daily" {
				count, err := strconv.Atoi(row[6])
				if err != nil {
					t.Fatal(err)
				}
				dailyTotal += count
			}
		}
		if !slices.Equal(categoryCodes, period.categories) {
			t.Errorf("%s: category codes %v, want %v", period.key, categoryCodes, period.categories)
		}
		if dailyTotal != len(period.categories) {
			t.Errorf("%s: unexpected sum of daily counts %d", period.key, dailyTotal)
		}
	}

	if _, err := db.Exec(context.Background(), `UPDATE users SET role = 'user' WHERE role = 'analyst'`); err != nil {
		t.Fatal(err)
	}
	if got := c.do("GET", path, nil, nil); got != http.StatusForbidden {
		t.Errorf("export after role change: status %d", got)
	}
}
