package main

import "testing"

func TestEncodeJSONPutsSchemaVersionFirst(t *testing.T) {
	for _, tc := range []struct {
		name   string
		report any
		want   string
	}{
		{"fields", struct {
			Path string `json:"path"`
			OK   bool   `json:"ok"`
		}{"a<b>&c", true}, "{\n  \"schema_version\": 1,\n  \"path\": \"a<b>&c\",\n  \"ok\": true\n}\n"},
		{"empty", struct{}{}, "{\n  \"schema_version\": 1\n}\n"},
	} {
		got, err := encodeJSON(tc.report)
		if err != nil || string(got) != tc.want {
			t.Errorf("%s: encodeJSON = %q, %v; want %q", tc.name, got, err, tc.want)
		}
	}
	for _, report := range []any{[]int{1}, (*struct{})(nil)} {
		if got, err := encodeJSON(report); err == nil {
			t.Errorf("encodeJSON(%#v) = %q, want an error", report, got)
		}
	}
}
