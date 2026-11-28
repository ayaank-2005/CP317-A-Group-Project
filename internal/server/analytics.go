package server

import (
	"context"
	"net/http"
	"time"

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
