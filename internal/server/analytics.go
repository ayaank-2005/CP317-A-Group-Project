package server

import (
	"bytes"
	"context"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"scamshield/internal/analytics"
)

type analyticsDB struct{ app *App }

func (d analyticsDB) Stats(ctx context.Context, from, to time.Time) (analytics.Stats, error) {
	return analytics.Compute(ctx, d.app.db, from, to)
}

func (a *App) handleAnalytics(w http.ResponseWriter, r *http.Request) {
	if !a.requireAnalyst(w, r) {
		return
	}
	analytics.Dashboard(func(context.Context) (analytics.Store, error) {
		return analyticsDB{a}, nil
	})(w, r)
}

func (a *App) handleAnalyticsExport(w http.ResponseWriter, r *http.Request) {
	if !a.requireAnalyst(w, r) {
		return
	}
	period, ok := analytics.ParseRange(r.URL.Query().Get("period"), time.Now())
	if !ok {
		writeError(w, http.StatusBadRequest, `Period must be "week", "month", "quarter" or "year".`)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	var stats analytics.Stats
	// Keep the category and daily counts on the same snapshot while reviews are ongoing.
	options := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	err := pgx.BeginTxFunc(ctx, a.db, options, func(tx pgx.Tx) error {
		var err error
		stats, err = analytics.ComputeSummary(ctx, tx, period.From, period.To)
		return err
	})
	if err != nil {
		serverError(w, err)
		return
	}

	var file bytes.Buffer
	if err := analytics.WriteCSV(&file, period, stats); err != nil {
		serverError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="scam-analytics-`+period.Key+`.csv"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(file.Bytes())
}
