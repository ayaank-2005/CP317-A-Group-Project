package analytics

import (
	"encoding/csv"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// WriteCSV exports aggregate counts for an inclusive date range in UTC.
func WriteCSV(dst io.Writer, rg Range, stats Stats) error {
	from := rg.From.Format("2006-01-02")
	to := rg.To.AddDate(0, 0, -1).Format("2006-01-02")
	rows := make([][]string, 0, 2+len(stats.Categories)+len(stats.Trend))
	rows = append(rows, []string{
		"period_start_utc", "period_end_utc", "metric", "date_utc",
		"category_code", "category_name", "approved_reports",
	})
	appendCount := func(metric, date, code, name string, count int) {
		rows = append(rows, []string{from, to, metric, date, code, name, strconv.Itoa(count)})
	}
	total := 0
	for _, category := range stats.Categories {
		total += category.Reports
	}
	appendCount("total", "", "", "", total)
	for _, category := range stats.Categories {
		appendCount("category", "", spreadsheetText(category.Code), spreadsheetText(category.Name), category.Reports)
	}
	for _, day := range stats.Trend {
		appendCount("daily", day.Date, "", "", day.Reports)
	}

	w := csv.NewWriter(dst)
	w.UseCRLF = true
	return w.WriteAll(rows)
}

func spreadsheetText(value string) string {
	trimmed := strings.TrimLeftFunc(value, unicode.IsSpace)
	first, _ := utf8.DecodeRuneInString(trimmed)
	if strings.HasPrefix(value, "\t") || strings.HasPrefix(value, "\r") || strings.HasPrefix(value, "\n") ||
		strings.ContainsRune("=+-@＝＋－＠", first) {
		return "'" + value
	}
	return value
}
