package analytics

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type fakeStore struct {
	stats Stats
	err   error
	from  time.Time
	to    time.Time
}

func (f *fakeStore) Stats(_ context.Context, from, to time.Time) (Stats, error) {
	f.from, f.to = from, to
	return f.stats, f.err
}

func provider(s Store, err error) Provider {
	return func(context.Context) (Store, error) { return s, err }
}

func get(h http.HandlerFunc, target string, header map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func TestParseRange(t *testing.T) {
	now := time.Date(2026, 11, 27, 15, 30, 0, 0, time.UTC)

	rg, ok := ParseRange("", now)
	if !ok || rg.Key != "week" {
		t.Fatalf("default period: %+v ok=%v", rg, ok)
	}
	if got := rg.From.Format("2006-01-02"); got != "2026-11-21" {
		t.Errorf("week starts %s, want 2026-11-21", got)
	}
	if got := rg.To.Format("2006-01-02"); got != "2026-11-28" {
		t.Errorf("week ends (exclusive) %s, want 2026-11-28", got)
	}
	if days := int(rg.To.Sub(rg.From).Hours() / 24); days != 7 {
		t.Errorf("week spans %d days, want 7", days)
	}

	for key, days := range map[string]int{"month": 30, "quarter": 90, "year": 365} {
		rg, ok := ParseRange(key, now)
		if !ok {
			t.Fatalf("%s should be valid", key)
		}
		if got := int(rg.To.Sub(rg.From).Hours() / 24); got != days {
			t.Errorf("%s spans %d days, want %d", key, got, days)
		}
	}

	if _, ok := ParseRange("decade", now); ok {
		t.Error("unknown period accepted")
	}
}

func TestDashboard(t *testing.T) {
	fs := &fakeStore{stats: Stats{
		Categories: []CategoryStat{{"bank", "Bank impersonation", 3}, {"job", "Job scam", 1}},
		Trend:      []TrendPoint{{"2026-11-27", 4}},
		TopDomains: []SenderStat{{"bad.example", 3}},
	}}
	h := Dashboard(provider(fs, nil))

	rec := get(h, "/api/analytics?period=month", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var resp Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Period != "month" || resp.TotalReports != 4 {
		t.Errorf("period/total = %s/%d, want month/4", resp.Period, resp.TotalReports)
	}
	if len(resp.Categories) != 2 || resp.Categories[0].Code != "bank" {
		t.Errorf("categories not passed through in order: %+v", resp.Categories)
	}
	if days := int(fs.to.Sub(fs.from).Hours() / 24); days != 30 {
		t.Errorf("store asked for %d days, want 30", days)
	}
}

func TestDashboardNoReportsGivesEmptyLists(t *testing.T) {
	rec := get(Dashboard(provider(&fakeStore{}, nil)), "/api/analytics", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var raw map[string]json.RawMessage
	json.Unmarshal(rec.Body.Bytes(), &raw)
	for _, key := range []string{"categories", "trend", "topDomains", "topPhones"} {
		if string(raw[key]) != "[]" {
			t.Errorf("%s = %s, want []", key, raw[key])
		}
	}
	if string(raw["totalReports"]) != "0" {
		t.Errorf("totalReports = %s, want 0", raw["totalReports"])
	}
}

func TestDashboardErrors(t *testing.T) {
	if rec := get(Dashboard(provider(&fakeStore{}, nil)), "/api/analytics?period=bogus", nil); rec.Code != http.StatusBadRequest {
		t.Errorf("bad period: %d", rec.Code)
	}
	if rec := get(Dashboard(provider(nil, errors.New("down"))), "/api/analytics", nil); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("db down: %d", rec.Code)
	}
	if rec := get(Dashboard(provider(&fakeStore{err: errors.New("boom")}, nil)), "/api/analytics", nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("query failed: %d", rec.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/analytics", nil)
	rec := httptest.NewRecorder()
	Dashboard(provider(&fakeStore{}, nil))(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", rec.Code)
	}
}
