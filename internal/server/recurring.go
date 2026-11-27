
package server

import (
    "net/http"
    "time"
)

// REP-2: Recurring Report Sender

type RecurringSender struct {
    AreaCode        string `json:"areaCode"`
    TelephoneNumber string `json:"telephoneNumber"`
    ReportCount     int64  `json:"reportCount"`
}

type RecurringReport struct {
    ReportID     string    `json:"reportId"`
    SubmissionID string    `json:"submissionId"`
    SubmittedBy  string    `json:"submittedBy"`
    Description  string    `json:"description"`
    SubmittedAt  time.Time `json:"submittedAt"`
}

// Restrict access to signed-in fraud specialists.
func (a *App) requireAnalyst(
    w http.ResponseWriter,
    r *http.Request,
) bool {

    user := a.requireUser(w, r)

    if user == nil {
        return false
    }

    if user.Role != "analyst" {
        writeError(
            w,
            http.StatusForbidden,
            "Fraud specialist access required.",
        )
        return false
    }

    return true
}

// Retrieve grouped and sorted telephone reports.
func (a *App) handleRecurringSenders(
    w http.ResponseWriter,
    r *http.Request,
) {

    if !a.requireAnalyst(w, r) {
        return
    }

    rows, err := a.db.Query(r.Context(), `
        SELECT
            area_code,
            telephone_number,
            report_count
        FROM recurring_report_senders
        ORDER BY
            report_count DESC,
            area_code ASC,
            telephone_number ASC
    `)

    if err != nil {
        serverError(w, err)
        return
    }

    defer rows.Close()

    results := make([]RecurringSender, 0)

    for rows.Next() {

        var sender RecurringSender

        err := rows.Scan(
            &sender.AreaCode,
            &sender.TelephoneNumber,
            &sender.ReportCount,
        )

        if err != nil {
            serverError(w, err)
            return
        }

        results = append(results, sender)
    }

    if err := rows.Err(); err != nil {
        serverError(w, err)
        return
    }

    writeJSON(w, http.StatusOK, results)
}

// Retrieve individual submissions for a telephone number.
func (a *App) handleRecurringReports(
    w http.ResponseWriter,
    r *http.Request,
) {

    if !a.requireAnalyst(w, r) {
        return
    }

    phone := r.URL.Query().Get("phone")

    if phone == "" {

        writeError(
            w,
            http.StatusBadRequest,
            "Telephone number is required.",
        )

        return
    }

    rows, err := a.db.Query(r.Context(), `
        SELECT
            report_id::text,
            submission_id::text,
            submitted_by,
            description,
            submitted_at
        FROM recurring_report_details
        WHERE telephone_number = $1
        ORDER BY
            submitted_by ASC,
            submitted_at DESC
    `, phone)

    if err != nil {
        serverError(w, err)
        return
    }

    defer rows.Close()

    results := make([]RecurringReport, 0)

    for rows.Next() {

        var report RecurringReport

        err := rows.Scan(
            &report.ReportID,
            &report.SubmissionID,
            &report.SubmittedBy,
            &report.Description,
            &report.SubmittedAt,
        )

        if err != nil {
            serverError(w, err)
            return
        }

        results = append(results, report)
    }

    if err := rows.Err(); err != nil {
        serverError(w, err)
        return
    }

    writeJSON(w, http.StatusOK, results)
}
