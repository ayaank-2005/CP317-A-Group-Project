package server

// UI-5-T1: scam alerts. Signed-in users choose scam types and keywords; the
// trigger in alerts.sql adds an alert when a moderator approves a matching
// report. These handlers only read and change one user's settings and alerts.

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"scamshield/internal/alerts"
)

type alertLimits struct {
	MaxKeywords      int `json:"maxKeywords"`
	MinKeywordLength int `json:"minKeywordLength"`
	MaxKeywordLength int `json:"maxKeywordLength"`
}

type alertSettingsReply struct {
	alerts.Settings
	Limits alertLimits `json:"limits"`
}

func settingsReply(s alerts.Settings) alertSettingsReply {
	if s.Topics == nil {
		s.Topics = []string{}
	}
	if s.Keywords == nil {
		s.Keywords = []string{}
	}
	return alertSettingsReply{Settings: s, Limits: alertLimits{
		alerts.MaxKeywords, alerts.MinKeywordRunes, alerts.MaxKeywordRunes,
	}}
}

type alertMatched struct {
	Topic    bool     `json:"topic"`
	Keywords []string `json:"keywords"`
}

// alertItem is the card shape alerts.js renders.
type alertItem struct {
	ID        int64        `json:"id"`
	ReportID  string       `json:"reportId"`
	Category  category     `json:"category"`
	Sender    *sender      `json:"sender"`
	Summary   string       `json:"summary"`
	Matched   alertMatched `json:"matched"`
	CreatedAt time.Time    `json:"createdAt"`
	Read      bool         `json:"read"`
	Link      string       `json:"link"`
}

// handleGetAlertSettings returns the user's settings, or the defaults (on,
// nothing chosen) if they've never saved any.
func (a *App) handleGetAlertSettings(w http.ResponseWriter, r *http.Request) {
	user := a.requireUser(w, r)
	if user == nil {
		return
	}
	s := alerts.Settings{Enabled: true}
	err := a.db.QueryRow(r.Context(), `
		SELECT p.enabled,
		       ARRAY(SELECT c.code FROM scam_categories c WHERE c.id = ANY (p.topics) ORDER BY c.id),
		       p.keywords
		FROM alert_preferences p
		WHERE p.user_id = $1`, user.ID,
	).Scan(&s.Enabled, &s.Topics, &s.Keywords)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, settingsReply(s))
}

func (a *App) handleSaveAlertSettings(w http.ResponseWriter, r *http.Request) {
	user := a.requireUser(w, r)
	if user == nil {
		return
	}
	var in alerts.Settings
	if !readJSON(w, r, &in) {
		return
	}

	rows, err := a.db.Query(r.Context(), `SELECT code FROM scam_categories`)
	if err != nil {
		serverError(w, err)
		return
	}
	codes, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		serverError(w, err)
		return
	}
	valid := make(map[string]bool, len(codes))
	for _, c := range codes {
		valid[c] = true
	}

	clean, msg := alerts.CleanSettings(in, valid)
	if msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	if _, err := a.db.Exec(r.Context(), `
		INSERT INTO alert_preferences (user_id, enabled, topics, keywords)
		VALUES ($1, $2,
		        ARRAY(SELECT id FROM scam_categories WHERE code = ANY ($3::text[]) ORDER BY id),
		        $4::text[])
		ON CONFLICT (user_id) DO UPDATE
		SET enabled = EXCLUDED.enabled, topics = EXCLUDED.topics,
		    keywords = EXCLUDED.keywords, updated_at = now()`,
		user.ID, clean.Enabled, clean.Topics, clean.Keywords); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, settingsReply(clean))
}

func clampInt(s string, def, lo, hi int) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return max(lo, min(n, hi))
}

// handleListAlerts returns the user's alerts newest first. Alerts are joined
// to public_reports, so only approved (redacted) report text is ever shown,
// and an alert disappears if its report stops being public.
func (a *App) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	user := a.requireUser(w, r)
	if user == nil {
		return
	}
	q := r.URL.Query()
	page := clampInt(q.Get("page"), 1, 1, alerts.MaxPage)
	size := clampInt(q.Get("pageSize"), alerts.DefaultPageSize, 1, alerts.MaxPageSize)
	unreadOnly := q.Get("filter") == "unread"
	ctx := r.Context()

	var total, unread int
	if err := a.db.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE NOT $2::bool OR a.read_at IS NULL),
		       count(*) FILTER (WHERE a.read_at IS NULL)
		FROM alerts a JOIN public_reports p ON p.id = a.report_id
		WHERE a.user_id = $1`, user.ID, unreadOnly,
	).Scan(&total, &unread); err != nil {
		serverError(w, err)
		return
	}

	items := []alertItem{}
	if total > 0 {
		rows, err := a.db.Query(ctx, `
			SELECT a.id, a.report_id::text, p.category, p.category_name, p.sender_type, p.sender,
			       p.redacted_content, a.matched_topic, a.matched_keywords, a.created_at,
			       a.read_at IS NOT NULL
			FROM alerts a JOIN public_reports p ON p.id = a.report_id
			WHERE a.user_id = $1 AND (NOT $2::bool OR a.read_at IS NULL)
			ORDER BY a.created_at DESC, a.id DESC
			LIMIT $3 OFFSET $4`, user.ID, unreadOnly, size, (page-1)*size)
		if err != nil {
			serverError(w, err)
			return
		}
		items, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (alertItem, error) {
			var it alertItem
			var sType, sValue *string
			var content string
			err := row.Scan(&it.ID, &it.ReportID, &it.Category.Code, &it.Category.Name, &sType, &sValue,
				&content, &it.Matched.Topic, &it.Matched.Keywords, &it.CreatedAt, &it.Read)
			if sType != nil && sValue != nil {
				it.Sender = &sender{Type: *sType, Value: *sValue}
			}
			if it.Matched.Keywords == nil {
				it.Matched.Keywords = []string{}
			}
			it.Summary = alerts.Summarize(content)
			it.Link = alerts.LinkFor(it.ReportID)
			return it, err
		})
		if err != nil {
			serverError(w, err)
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"alerts": items, "total": total, "unread": unread, "page": page, "pageSize": size,
	})
}

// handleMarkAlertsRead marks {ids:[...]} or {all:true} as read.
func (a *App) handleMarkAlertsRead(w http.ResponseWriter, r *http.Request) {
	user := a.requireUser(w, r)
	if user == nil {
		return
	}
	var in struct {
		IDs []int64 `json:"ids"`
		All bool    `json:"all"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if !in.All && len(in.IDs) == 0 {
		writeError(w, http.StatusBadRequest, "Choose which alerts to mark as read.")
		return
	}
	if len(in.IDs) > alerts.MaxMarkIDs {
		writeError(w, http.StatusBadRequest, "That is too many alerts at once.")
		return
	}
	for _, id := range in.IDs {
		if id <= 0 {
			writeError(w, http.StatusBadRequest, "That alert isn't valid.")
			return
		}
	}
	if in.IDs == nil {
		in.IDs = []int64{}
	}

	// The outer SELECT can't see upd's changes, hence the NOT IN.
	var marked, unread int
	if err := a.db.QueryRow(r.Context(), `
		WITH upd AS (
			UPDATE alerts SET read_at = now()
			WHERE user_id = $1 AND read_at IS NULL AND ($3::bool OR id = ANY ($2::bigint[]))
			RETURNING id)
		SELECT (SELECT count(*) FROM upd),
		       (SELECT count(*) FROM alerts a JOIN public_reports p ON p.id = a.report_id
		        WHERE a.user_id = $1 AND a.read_at IS NULL AND a.id NOT IN (SELECT id FROM upd))`,
		user.ID, in.IDs, in.All,
	).Scan(&marked, &unread); err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"marked": marked, "unread": unread})
}
