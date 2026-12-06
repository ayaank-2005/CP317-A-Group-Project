
package analytics

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"time"
)

// the data the front end receives

type CategoryStat struct {
	Code    string `json:"code"`
	Name    string `json:"name"`
	Reports int    `json:"reports"`
}

type TrendPoint struct {
	Date    string `json:"date"` // YYYY-MM-DD format
	Reports int    `json:"reports"`
}

type SenderStat struct {
	Value   string `json:"value"`
	Reports int    `json:"reports"`
}

// database layer returns for one reporting period.
type Stats struct {
	Categories []CategoryStat // most reported first
	Trend      []TrendPoint   // one point per day, days with none get a value of 0
	TopDomains []SenderStat
	TopPhones  []SenderStat
}

type Response struct {
	Period       string         `json:"period"`
	PeriodLabel  string         `json:"periodLabel"`
	From         string         `json:"from"`
	To           string         `json:"to"`
	TotalReports int            `json:"totalReports"`
	Categories   []CategoryStat `json:"categories"`
	Trend        []TrendPoint   `json:"trend"`
	TopDomains   []SenderStat   `json:"topDomains"`
	TopPhones    []SenderStat   `json:"topPhones"`
}

// reporting periods 

type Range struct {
	Key   string
	Label string
	From  time.Time
	To    time.Time
}

var periods = map[string]struct {
	label string
	days  int
}{
	"week":    {"This week", 7},
	"month":   {"Last 30 days", 30},
	"quarter": {"Last 90 days", 90},
	"year":    {"Last 12 months", 365},
}

const defaultPeriod = "week"

// ParseRange turns ?period= into a Range
// If empty key, it will mean that it is the current week
func ParseRange(key string, now time.Time) (Range, bool) {
	if key == "" {
		key = defaultPeriod
	}
	p, ok := periods[key]
	if !ok {
		return Range{}, false
	}
	today := now.UTC().Truncate(24 * time.Hour)
	return Range{
		Key:   key,
		Label: p.label,
		From:  today.AddDate(0, 0, -(p.days - 1)),
		To:    today.AddDate(0, 0, 1),
	}, true
}


type Store interface {
	Stats(ctx context.Context, from, to time.Time) (Stats, error)
}

type Provider func(ctx context.Context) (Store, error)

const (
	timeout        = 10 * time.Second
	unavailableMsg = "The analytics are temporarily unavailable. Please try again in a moment."
	failedMsg      = "Something went wrong on our side. Please try again."
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// function that has dashboard gives analytics for selected period
func Dashboard(get Provider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeError(w, http.StatusMethodNotAllowed, "That kind of request isn't supported.")
			return
		}

		rg, ok := ParseRange(r.URL.Query().Get("period"), time.Now())
		if !ok {
			writeError(w, http.StatusBadRequest, `Period must be "week", "month", "quarter" or "year".`)
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()

		st, err := get(ctx)
		if err != nil {
			log.Printf("analytics: database unavailable: %v", err)
			writeError(w, http.StatusServiceUnavailable, unavailableMsg)
			return
		}

		stats, err := st.Stats(ctx, rg.From, rg.To)
		if err != nil {
			log.Printf("analytics: query failed: %v", err)
			writeError(w, http.StatusInternalServerError, failedMsg)
			return
		}

		total := 0
		for _, c := range stats.Categories {
			total += c.Reports
		}

		resp := Response{
			Period:       rg.Key,
			PeriodLabel:  rg.Label,
			From:         rg.From.Format("2006-01-02"),
			To:           rg.To.AddDate(0, 0, -1).Format("2006-01-02"),
			TotalReports: total,
			Categories:   stats.Categories,
			Trend:        stats.Trend,
			TopDomains:   stats.TopDomains,
			TopPhones:    stats.TopPhones,
		}
		if resp.Categories == nil {
			resp.Categories = []CategoryStat{}
		}
		if resp.Trend == nil {
			resp.Trend = []TrendPoint{}
		}
		if resp.TopDomains == nil {
			resp.TopDomains = []SenderStat{}
		}
		if resp.TopPhones == nil {
			resp.TopPhones = []SenderStat{}
		}
		writeJSON(w, http.StatusOK, resp)
	}
}
