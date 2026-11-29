package analytics

import (
	"bytes"
	"encoding/csv"
	"reflect"
	"testing"
	"time"
)

func TestWriteCSV(t *testing.T) {
	period, _ := ParseRange("week", time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC))
	stats := Stats{
		Categories: []CategoryStat{{Code: "bank", Name: "Bank, \"online\"", Reports: 2}, {Code: "other", Name: " =2+2", Reports: 1}},
		Trend:      []TrendPoint{{Date: "2026-11-22", Reports: 0}, {Date: "2026-11-28", Reports: 3}},
		TopPhones:  []SenderStat{{Value: "+14165550142", Reports: 3}},
	}
	var file bytes.Buffer
	if err := WriteCSV(&file, period, stats); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&file).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"period_start_utc", "period_end_utc", "metric", "date_utc", "category_code", "category_name", "approved_reports"},
		{"2026-11-22", "2026-11-28", "total", "", "", "", "3"},
		{"2026-11-22", "2026-11-28", "category", "", "bank", "Bank, \"online\"", "2"},
		{"2026-11-22", "2026-11-28", "category", "", "other", "' =2+2", "1"},
		{"2026-11-22", "2026-11-28", "daily", "2026-11-22", "", "", "0"},
		{"2026-11-22", "2026-11-28", "daily", "2026-11-28", "", "", "3"},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Errorf("CSV rows = %v, want %v", rows, want)
	}
}
