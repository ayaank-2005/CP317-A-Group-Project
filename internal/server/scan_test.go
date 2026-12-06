package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The scanner needs no database, so these run without TEST_DATABASE_URL.
func TestScanRoute(t *testing.T) {
	h := (&App{}).Handler()

	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/scan", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec := post(`{"input":"FINAL NOTICE: your account will be suspended. Buy gift cards within 24 hours. https://bit.ly/example"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("scam text: status %d, want 200", rec.Code)
	}
	if !strings.Contains(strings.ToLower(rec.Body.String()), "high") {
		t.Errorf("scam text should score high, got %s", rec.Body.String())
	}

	rec = post(`{"input":""}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"error"`) {
		t.Errorf("empty input should give a friendly error, got %d %s", rec.Code, rec.Body.String())
	}
}
