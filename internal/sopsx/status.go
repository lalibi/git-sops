package sopsx

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// nativeStatus answers IsEncrypted without starting SOPS for the shapes SOPS itself writes.
// sure is false for anything unusual (key groups, odd scalar types, YAML aliases, INI files):
// only `sops filestatus` can classify those, so the caller asks it. When sure is true the
// answer matches filestatus, which reports encrypted when the file's SOPS metadata loads and
// carries a MAC.
func nativeStatus(format string, blob []byte) (encrypted, sure bool) {
	if !LooksEncrypted(blob) {
		return false, true // no metadata section, or no MAC in it
	}
	var meta map[string]any
	switch format {
	case "json":
		meta, sure = jsonMetadata(blob)
	case "yaml":
		meta, sure = yamlMetadata(blob)
	case "dotenv":
		meta, sure = dotenvMetadata(blob)
	default:
		return false, false
	}
	if !sure {
		return false, false
	}
	if meta == nil {
		return false, true // the file has no SOPS metadata
	}
	return checkMetadata(meta)
}

// otherScalar stands for a number or boolean, which SOPS converts where it expects a string.
type otherScalar struct{}

// backends are the key types SOPS records in flat metadata. An unknown one makes the result unsure,
// because a newer SOPS may load it.
var backends = map[string]bool{"age": true, "pgp": true, "kms": true, "gcp_kms": true, "azure_kv": true, "hc_vault": true, "hckms": true}

var cryptRules = []string{"encrypted_suffix", "unencrypted_suffix", "encrypted_regex", "unencrypted_regex", "encrypted_comment_regex", "unencrypted_comment_regex"}

func checkMetadata(meta map[string]any) (encrypted, sure bool) {
	if len(meta) == 0 {
		return false, true // SOPS treats an empty section as missing metadata
	}
	keys := 0
	for name, value := range meta {
		if list, ok := value.([]any); ok && backends[name] {
			for _, entry := range list {
				fields, ok := entry.(map[string]any)
				if !ok {
					return false, false
				}
				for _, v := range fields {
					if !isScalar(v) {
						return false, false
					}
				}
			}
			keys += len(list)
			continue
		}
		if !isScalar(value) {
			return false, false // key_groups, nested values, nulls: let SOPS decide
		}
	}
	mac, ok := meta["mac"].(string)
	if _, present := meta["mac"]; present && !ok {
		return false, false
	}
	if !ok || mac == "" {
		return false, true // loads without a MAC, or fails to load: not encrypted either way
	}
	modified, ok := meta["lastmodified"].(string)
	if !ok {
		return false, false
	}
	if _, err := time.Parse(time.RFC3339, modified); err != nil {
		return false, false
	}
	if version, ok := meta["version"].(string); !ok || version == "" {
		return false, false
	}
	rules := 0
	for _, rule := range cryptRules {
		if v, present := meta[rule]; present {
			if s, ok := v.(string); !ok || s != "" {
				rules++
			}
		}
	}
	if rules > 1 || keys == 0 {
		return false, false
	}
	return true, true
}

func isScalar(v any) bool {
	switch v.(type) {
	case string, otherScalar:
		return true
	}
	return false
}

// jsonMetadata returns the top-level "sops" object, nil when there is none.
func jsonMetadata(blob []byte) (map[string]any, bool) {
	dec := json.NewDecoder(bytes.NewReader(blob))
	dec.UseNumber()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	var raw json.RawMessage
	found := false
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, false
		}
		if tok == "sops" {
			if found {
				return nil, false // SOPS refuses a duplicate entry
			}
			raw, found = value, true
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false // trailing content
	}
	if !found {
		return nil, true
	}
	var value any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&value); err != nil {
		return nil, false
	}
	meta, ok := fromJSON(value).(map[string]any)
	return meta, ok
}

func fromJSON(v any) any {
	switch v := v.(type) {
	case string:
		return v
	case json.Number, bool:
		return otherScalar{}
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = fromJSON(e)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, e := range v {
			out[k] = fromJSON(e)
		}
		return out
	}
	return nil // null
}

// yamlMetadata returns the "sops" mapping of the first document, which is where SOPS reads it.
// Every document must still parse.
func yamlMetadata(blob []byte) (map[string]any, bool) {
	dec := yaml.NewDecoder(bytes.NewReader(blob))
	var meta map[string]any
	for count := 0; ; count++ {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if err == io.EOF && count > 0 {
			return meta, true
		}
		if err != nil || doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
			return nil, false
		}
		var section *yaml.Node
		top := doc.Content[0].Content
		for i := 0; i+1 < len(top); i += 2 {
			if top[i].Kind != yaml.ScalarNode || top[i].Value == "<<" {
				return nil, false
			}
			if top[i].Value == "sops" {
				if section != nil {
					return nil, false
				}
				section = top[i+1]
			}
		}
		if section == nil {
			continue
		}
		value, ok := fromYAML(section)
		m, isMap := value.(map[string]any)
		if !ok || !isMap {
			return nil, false
		}
		if count == 0 {
			meta = m
		}
	}
}

func fromYAML(n *yaml.Node) (any, bool) {
	switch n.Kind {
	case yaml.ScalarNode:
		switch n.Tag {
		case "!!str":
			return n.Value, true
		case "!!int", "!!float", "!!bool":
			return otherScalar{}, true
		}
		return nil, false // null, timestamps, binary and custom tags
	case yaml.SequenceNode:
		out := make([]any, len(n.Content))
		for i, c := range n.Content {
			v, ok := fromYAML(c)
			if !ok {
				return nil, false
			}
			out[i] = v
		}
		return out, true
	case yaml.MappingNode:
		out := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.Tag != "!!str" || k.Value == "<<" {
				return nil, false
			}
			if _, dup := out[k.Value]; dup {
				return nil, false
			}
			v, ok := fromYAML(n.Content[i+1])
			if !ok {
				return nil, false
			}
			out[k.Value] = v
		}
		return out, true
	}
	return nil, false // aliases
}

var dotenvKey = regexp.MustCompile(`^([a-z_]+)__list_(\d+)__map_([a-z_]+)$`)

// dotenvMetadata rebuilds the metadata SOPS stores as sops_-prefixed lines.
func dotenvMetadata(blob []byte) (map[string]any, bool) {
	meta := map[string]any{}
	lists := map[string]map[int]map[string]any{}
	for line := range strings.SplitSeq(string(blob), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok || strings.ContainsAny(line, "\r") {
			return nil, false
		}
		name, ok = strings.CutPrefix(name, "sops_")
		if !ok {
			continue
		}
		if strings.ContainsAny(name, " \t") || strings.HasPrefix(value, `"`) || strings.HasPrefix(value, "'") {
			return nil, false
		}
		if m := dotenvKey.FindStringSubmatch(name); m != nil {
			if !backends[m[1]] {
				return nil, false
			}
			index, err := strconv.Atoi(m[2])
			if err != nil {
				return nil, false
			}
			if lists[m[1]] == nil {
				lists[m[1]] = map[int]map[string]any{}
			}
			if lists[m[1]][index] == nil {
				lists[m[1]][index] = map[string]any{}
			}
			if _, dup := lists[m[1]][index][m[3]]; dup {
				return nil, false
			}
			lists[m[1]][index][m[3]] = value
			continue
		}
		if strings.Contains(name, "__") {
			return nil, false
		}
		if _, dup := meta[name]; dup {
			return nil, false
		}
		meta[name] = value
	}
	for backend, entries := range lists {
		if _, clash := meta[backend]; clash {
			return nil, false
		}
		list := make([]any, len(entries))
		for i := range list {
			entry, ok := entries[i]
			if !ok {
				return nil, false // a gap in the indexes
			}
			list[i] = entry
		}
		meta[backend] = list
	}
	if len(meta) == 0 {
		return nil, true
	}
	return meta, true
}
