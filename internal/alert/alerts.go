// Package alerts checks alert settings and builds alert summaries (UI-5-T1).
// The HTTP handlers are in internal/server/alerts.go; matching a report to users happens
// in the database trigger in alerts.sql.
package alerts

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxKeywords     = 10 // per member (also enforced by a CHECK in db/alerts.sql)
	MinKeywordRunes = 2
	MaxKeywordRunes = 40

	DefaultPageSize = 10
	MaxPageSize     = 50
	MaxPage         = 10000
	MaxMarkIDs      = 100

	SummaryRunes = 140 // length of the short description shown in an alert
)

// Settings are a user's alert choices. Topics are category codes from /api/categories.
type Settings struct {
	Enabled  bool     `json:"enabled"`
	Topics   []string `json:"topics"`
	Keywords []string `json:"keywords"`
}

var (
	ErrKeywordLength = errors.New("keyword length")
	ErrKeywordChars  = errors.New("keyword characters")
)

// CleanKeyword collapses whitespace and validates one keyword. Case is kept as typed.
func CleanKeyword(s string) (string, error) {
	s = strings.Join(strings.Fields(s), " ")
	n := utf8.RuneCountInString(s)
	if n < MinKeywordRunes || n > MaxKeywordRunes {
		return "", ErrKeywordLength
	}
	hasWord := false
	for _, r := range s {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return "", ErrKeywordChars
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			hasWord = true
		}
	}
	if !hasWord { // e.g. "--"
		return "", ErrKeywordChars
	}
	return s, nil
}

// CleanSettings validates and dedupes submitted settings. The string is an error message for
// the user, or "" if everything is fine. Slices are never nil so they encode as [].
func CleanSettings(in Settings, validTopics map[string]bool) (Settings, string) {
	out := Settings{Enabled: in.Enabled, Topics: []string{}, Keywords: []string{}}

	seen := map[string]bool{}
	for _, t := range in.Topics {
		t = strings.TrimSpace(t)
		if !validTopics[t] {
			return out, "That type of scam isn't recognised. Please choose from the list."
		}
		if !seen[t] {
			seen[t] = true
			out.Topics = append(out.Topics, t)
		}
	}

	seen = map[string]bool{}
	for _, k := range in.Keywords {
		if strings.TrimSpace(k) == "" {
			continue
		}
		k, err := CleanKeyword(k)
		switch {
		case errors.Is(err, ErrKeywordLength):
			return out, fmt.Sprintf("Keywords need to be between %d and %d characters.", MinKeywordRunes, MaxKeywordRunes)
		case err != nil:
			return out, "Keywords can only contain letters, numbers and ordinary punctuation, and need at least one letter or number."
		}
		key := strings.ToLower(k)
		if !seen[key] {
			seen[key] = true
			out.Keywords = append(out.Keywords, k)
		}
	}
	if len(out.Keywords) > MaxKeywords {
		return out, fmt.Sprintf("You can add up to %d keywords. Remove one to add another.", MaxKeywords)
	}
	return out, ""
}

// Summarize shortens report text for the alert list, cutting at a word and never inside a [MASK] tag.
func Summarize(content string) string {
	s := strings.Join(strings.Fields(content), " ")
	r := []rune(s)
	if len(r) <= SummaryRunes {
		return s
	}
	cut := r[:SummaryRunes]
	if i := lastRune(cut, '['); i >= 0 && lastRune(cut, ']') < i { // don't split a tag
		cut = cut[:i]
	}
	if j := lastRune(cut, ' '); j > SummaryRunes/2 {
		cut = cut[:j]
	}
	return strings.TrimRight(string(cut), " ,;:.-") + "…"
}

func lastRune(rs []rune, want rune) int {
	for i := len(rs) - 1; i >= 0; i-- {
		if rs[i] == want {
			return i
		}
	}
	return -1
}

// LinkFor is the database page link for one report.
func LinkFor(reportID string) string { return "#database?report=" + reportID }
