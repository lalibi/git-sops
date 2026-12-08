package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/lalibi/git-sops/internal/ui"
	"github.com/spf13/cobra"
)

// jsonSchemaVersion is the schema_version of every --json document. It changes only when a field
// is removed, renamed or changes type or meaning; new fields can appear without a change.
const jsonSchemaVersion = 1

// addJSONFlag adds --json. A command that sees it set calls startJSON before printing anything.
func addJSONFlag(cmd *cobra.Command, on *bool) {
	cmd.Flags().BoolVar(on, "json", false, "print one JSON document on standard output; the usual report goes to standard error")
}

// startJSON moves the human-readable report to standard error, so standard output carries only
// the JSON document.
func startJSON(on bool) {
	if on {
		ui.ReportToStderr()
	}
}

func printJSON(report any) error {
	doc, err := encodeJSON(report)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(doc)
	return err
}

// encodeJSON encodes report, which must be a JSON object, with schema_version as its first field.
func encodeJSON(report any) ([]byte, error) {
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(report); err != nil {
		return nil, err
	}
	fields, ok := bytes.CutPrefix(bytes.TrimSpace(body.Bytes()), []byte("{"))
	if !ok {
		return nil, fmt.Errorf("a --json report must be an object, not %T", report)
	}
	doc := fmt.Appendf(nil, `{"schema_version":%d`, jsonSchemaVersion)
	if !bytes.Equal(fields, []byte("}")) {
		doc = append(doc, ',')
	}
	var out bytes.Buffer
	if err := json.Indent(&out, append(doc, fields...), "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}
