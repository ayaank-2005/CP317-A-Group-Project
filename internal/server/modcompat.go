package server

import (
	"context"
	"net/http"
	"sync"

	"scamshield/internal/moderation"
	"scamshield/internal/store"
)

// The Moderate page talks to the /api/mod-* routes (internal/moderation).
// Those handlers were written for an access-key login; here they are guarded
// by the normal session instead, so only a signed-in moderator can use them.

var (
	modMu    sync.Mutex
	modStore *store.Store
)

// openModStore connects on first use. store.New reads DATABASE_URL.
func openModStore(ctx context.Context) (moderation.Store, error) {
	modMu.Lock()
	defer modMu.Unlock()
	if modStore == nil {
		s, err := store.New(ctx)
		if err != nil {
			return nil, err
		}
		modStore = s
	}
	return modStore, nil
}

func (a *App) modOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.requireModerator(w, r) == nil {
			return // requireModerator already wrote the 401/403
		}
		next(w, r)
	}
}

func (a *App) registerModerationRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/mod-queue", a.modOnly(moderation.ReviewQueue(openModStore)))
	mux.HandleFunc("GET /api/mod-candidates", a.modOnly(moderation.Candidates(openModStore)))
	mux.HandleFunc("POST /api/mod-decision", a.modOnly(moderation.Decide(openModStore)))
	mux.HandleFunc("GET /api/mod-history", a.modOnly(moderation.History(openModStore)))
}
