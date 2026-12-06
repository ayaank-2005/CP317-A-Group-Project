package server

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"scamshield/internal/rules"
)

// POST /api/scan: scores a pasted message, email or link with the rules engine.
// It needs no database. Raw submissions are never logged or stored.

var (
	scanOnce   sync.Once
	scanEngine *rules.Engine

	scanURLRe       = regexp.MustCompile(`https?://[^\s]+`)
	scanPhoneOnlyRe = regexp.MustCompile(`^[+\d\s().-]+$`)
	scanIPHostRe    = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}(:\d+)?(/|$)`)
	scanBareURLRe   = regexp.MustCompile(`(?i)^(www\.|[a-z0-9-]+(\.[a-z0-9-]+)+(:\d+)?(/|$))`)
)

const (
	scanMaxRunes = 10000
	scanMinRunes = 10
)

func scanProblem(w http.ResponseWriter, msg string) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "error", "message": msg})
}

func scanClassify(s string) string {
	switch {
	case scanIPHostRe.MatchString(s):
		return "url"
	case scanPhoneOnlyRe.MatchString(s):
		return "phone"
	case scanURLRe.MatchString(s) && strings.HasPrefix(strings.ToLower(s), "http"),
		scanBareURLRe.MatchString(s) && !strings.ContainsAny(s, " \n\t"):
		return "url"
	default:
		return "text"
	}
}

func (a *App) handleScan(w http.ResponseWriter, r *http.Request) {
	scanOnce.Do(func() { scanEngine = rules.NewEngine(rules.Defaults(), nil) })

	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		Input   string `json:"input"`   // field name the scanner script sends
		Content string `json:"content"` // accepted too, for older callers
		Type    string `json:"type"`    // ignored: the server classifies for itself
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		scanProblem(w, "We could not read your submission. Please try again.")
		return
	}

	text := strings.TrimSpace(req.Input)
	if text == "" {
		text = strings.TrimSpace(req.Content)
	}
	if text == "" {
		scanProblem(w, "Please enter a message, email, phone number, or URL before scanning.")
		return
	}
	if len([]rune(text)) > scanMaxRunes {
		scanProblem(w, "Your submission is too long. Please keep it under 10,000 characters.")
		return
	}

	kind := scanClassify(text)
	if kind == "phone" {
		scanProblem(w, "A phone number on its own is checked in the public scam database. Please use the database search.")
		return
	}
	if kind == "text" && len([]rune(text)) < scanMinRunes {
		scanProblem(w, "Your message is too short. Please enter at least 10 characters.")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	in := rules.Input{Type: kind, Text: text, URLs: scanURLRe.FindAllString(text, -1)}
	if kind == "url" && len(in.URLs) == 0 {
		in.URLs = []string{"https://" + text} // bare link such as bit.ly/abc
	}
	res := scanEngine.Assess(ctx, in)
	writeJSON(w, http.StatusOK, rules.BuildResponse(res, rules.PrimaryLanguage(r.Header.Get("Accept-Language"))))
}
