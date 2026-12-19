package sopsx

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// NativeDecryptEnv set to 0 makes every decryption start SOPS.
const NativeDecryptEnv = "GIT_SOPS_NATIVE_DECRYPT"

// Starting SOPS costs far more than decrypting, so git-sops decrypts the common shapes itself:
// age keys, one key group, and the binary and dotenv formats. It reproduces what
// `sops decrypt` prints byte for byte, following SOPS 3.13: the same value encryption, MAC
// and output layout. Anything else, and every failure, is left to SOPS, which then decides and
// reports. errLeftToSops marks those cases.
var errLeftToSops = errors.New("left to sops")

func leftToSops(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errLeftToSops, fmt.Sprintf(format, args...))
}

// decryptNative returns what `sops decrypt --input-type t.Encrypted --output-type t.Plain`
// prints for blob, decrypting with the age identities that env hands SOPS.
func decryptNative(t Types, blob []byte, env []string) ([]byte, error) {
	if bytes.IndexByte(blob, '\r') >= 0 {
		return nil, leftToSops("carriage return in the encrypted file")
	}
	var (
		items []item
		meta  *metadata
		err   error
	)
	switch {
	case t.Plain == "binary" && t.Encrypted == "json":
		items, meta, err = loadBinaryEnvelope(blob)
	case t.Plain == "dotenv" && t.Encrypted == "dotenv":
		items, meta, err = loadDotenv(blob)
	default:
		return nil, leftToSops("format %s", t.Plain)
	}
	if err != nil {
		return nil, err
	}
	rule, err := meta.rule()
	if err != nil {
		return nil, err
	}
	ids, err := nativeIdentities(env)
	if err != nil {
		return nil, err
	}
	key, err := meta.dataKey(ids)
	if err != nil {
		return nil, err
	}
	if err := decryptItems(items, meta, rule, key); err != nil {
		return nil, err
	}
	if t.Plain == "binary" {
		return []byte(items[0].value), nil
	}
	return emitDotenv(items), nil
}

// item is one entry of a flat SOPS tree: a value under key, or a comment.
type item struct {
	key     string
	value   string
	comment bool
}

// metadata is the sops section, as SOPS stores it.
type metadata struct {
	Age []struct {
		Recipient string `json:"recipient"`
		Enc       string `json:"enc"`
	} `json:"age"`
	LastModified            string `json:"lastmodified"`
	MAC                     string `json:"mac"`
	UnencryptedSuffix       string `json:"unencrypted_suffix"`
	EncryptedSuffix         string `json:"encrypted_suffix"`
	UnencryptedRegex        string `json:"unencrypted_regex"`
	EncryptedRegex          string `json:"encrypted_regex"`
	UnencryptedCommentRegex string `json:"unencrypted_comment_regex"`
	EncryptedCommentRegex   string `json:"encrypted_comment_regex"`
	MACOnlyEncrypted        bool   `json:"mac_only_encrypted"`
	Version                 string `json:"version"`

	// Shamir secret sharing splits the data key across key groups: left to SOPS.
	ShamirThreshold json.RawMessage `json:"shamir_threshold"`
	KeyGroups       json.RawMessage `json:"key_groups"`
	// Other key types play no part in decrypting with age.
	KMS     json.RawMessage `json:"kms"`
	GCPKMS  json.RawMessage `json:"gcp_kms"`
	HCKMS   json.RawMessage `json:"hckms"`
	AzureKV json.RawMessage `json:"azure_kv"`
	Vault   json.RawMessage `json:"hc_vault"`
	PGP     json.RawMessage `json:"pgp"`
}

// otherKeyTypes are the metadata entries of key types other than age.
var otherKeyTypes = []string{"kms", "gcp_kms", "hckms", "azure_kv", "hc_vault", "pgp"}

const defaultUnencryptedSuffix = "_unencrypted"

// macOnlyEncryptedInit starts the MAC of files with mac_only_encrypted, as in SOPS.
var macOnlyEncryptedInit = []byte{0x8a, 0x3f, 0xd2, 0xad, 0x54, 0xce, 0x66, 0x52, 0x7b, 0x10, 0x34, 0xf3, 0xd1, 0x47, 0xbe, 0xb, 0xb, 0x97, 0x5b, 0x3b, 0xf4, 0x4f, 0x72, 0xc6, 0xfd, 0xad, 0xec, 0x81, 0x76, 0xf2, 0x7d, 0x69}

// encryptionRule decides which values of the file are encrypted.
type encryptionRule struct {
	suffix   string
	re       *regexp.Regexp
	inverted bool // the suffix or regex names the encrypted keys rather than the plaintext ones
}

func (m *metadata) rule() (encryptionRule, error) {
	if !isEmptyJSON(m.ShamirThreshold) || !isEmptyJSON(m.KeyGroups) {
		return encryptionRule{}, leftToSops("key groups")
	}
	if m.UnencryptedCommentRegex != "" || m.EncryptedCommentRegex != "" {
		return encryptionRule{}, leftToSops("comment regex")
	}
	var rules []encryptionRule
	if m.UnencryptedSuffix != "" {
		rules = append(rules, encryptionRule{suffix: m.UnencryptedSuffix})
	}
	if m.EncryptedSuffix != "" {
		rules = append(rules, encryptionRule{suffix: m.EncryptedSuffix, inverted: true})
	}
	for _, r := range []struct {
		pattern  string
		inverted bool
	}{{m.UnencryptedRegex, false}, {m.EncryptedRegex, true}} {
		if r.pattern == "" {
			continue
		}
		re, err := regexp.Compile(r.pattern)
		if err != nil {
			return encryptionRule{}, leftToSops("regex %q", r.pattern)
		}
		rules = append(rules, encryptionRule{re: re, inverted: r.inverted})
	}
	switch len(rules) {
	case 0:
		return encryptionRule{suffix: defaultUnencryptedSuffix}, nil
	case 1:
		return rules[0], nil
	default:
		return encryptionRule{}, leftToSops("more than one encryption rule")
	}
}

// encrypted reports whether the value under key is encrypted. Flat formats have no deeper path.
func (r encryptionRule) encrypted(key string, comment bool) bool {
	if comment {
		// A comment's path is that of its parent, here the empty root: no key to match.
		return !r.inverted
	}
	var matched bool
	if r.re != nil {
		matched = r.re.MatchString(key)
	} else {
		matched = strings.HasSuffix(key, r.suffix)
	}
	return matched == r.inverted
}

func isEmptyJSON(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s == "" || s == "null" || s == "[]" || s == "0"
}

// dataKey opens the data key with the first age recipient the identities match.
func (m *metadata) dataKey(ids []age.Identity) ([]byte, error) {
	for _, k := range m.Age {
		r, err := age.Decrypt(armor.NewReader(strings.NewReader(k.Enc)), ids...)
		if err != nil {
			continue
		}
		key, err := io.ReadAll(r)
		if err == nil && len(key) == 32 {
			return key, nil
		}
	}
	return nil, leftToSops("no age identity opens the data key")
}

// decryptItems decrypts the values in place and checks the file's MAC over them.
func decryptItems(items []item, m *metadata, rule encryptionRule, key []byte) error {
	mac := sha512.New()
	if m.MACOnlyEncrypted {
		mac.Write(macOnlyEncryptedInit)
	}
	for i := range items {
		it := &items[i]
		encrypted := rule.encrypted(it.key, it.comment)
		if encrypted && it.value != "" { // SOPS leaves empty values as they are
			ad := ":"
			if !it.comment {
				ad = it.key + ":"
			}
			plain, kind, err := decryptValue(it.value, key, ad)
			switch {
			case it.comment && err != nil:
				// SOPS keeps a comment it cannot decrypt, as written by older versions.
			case err != nil:
				return err
			case it.comment != (kind == "comment"), !it.comment && kind != "str":
				// Other types would be printed and authenticated differently; SOPS writes
				// comments as comment and dotenv and binary values as str.
				return leftToSops("value of type %s", kind)
			default:
				it.value = plain
			}
		}
		if !it.comment && (encrypted || !m.MACOnlyEncrypted) {
			mac.Write([]byte(it.value))
		}
	}

	lastModified, err := time.Parse(time.RFC3339, m.LastModified)
	if err != nil {
		return leftToSops("lastmodified %q", m.LastModified)
	}
	fileMAC, kind, err := decryptValue(m.MAC, key, lastModified.Format(time.RFC3339))
	if err != nil || kind != "str" {
		return leftToSops("MAC cannot be decrypted")
	}
	if fileMAC != fmt.Sprintf("%X", mac.Sum(nil)) {
		return leftToSops("MAC mismatch")
	}
	return nil
}

var encryptedValue = regexp.MustCompile(`^ENC\[AES256_GCM,data:(.+),iv:(.+),tag:(.+),type:(.+)\]`)

// decryptValue opens one ENC[AES256_GCM,...] value. SOPS leaves empty values unencrypted.
func decryptValue(value string, key []byte, additionalData string) (plain, kind string, err error) {
	if value == "" {
		return "", "str", nil
	}
	m := encryptedValue.FindStringSubmatch(value)
	if m == nil {
		return "", "", leftToSops("value is not SOPS ciphertext")
	}
	var parts [3][]byte
	for i := range parts {
		if parts[i], err = base64.StdEncoding.DecodeString(m[i+1]); err != nil {
			return "", "", leftToSops("value is not base64")
		}
	}
	data, iv, tag := parts[0], parts[1], parts[2]
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", "", leftToSops("data key: %v", err)
	}
	if len(iv) == 0 {
		return "", "", leftToSops("empty IV")
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, len(iv))
	if err != nil {
		return "", "", leftToSops("IV: %v", err)
	}
	out, err := gcm.Open(nil, iv, append(slices.Clip(data), tag...), []byte(additionalData))
	if err != nil {
		return "", "", leftToSops("value fails authentication")
	}
	return string(out), m[4], nil
}

// loadBinaryEnvelope reads what SOPS writes for a binary file: {"data": "...", "sops": {...}}.
func loadBinaryEnvelope(blob []byte) ([]item, *metadata, error) {
	dec := json.NewDecoder(bytes.NewReader(blob))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, nil, leftToSops("not a JSON object")
	}
	var data *string
	var meta *metadata
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, nil, leftToSops("JSON: %v", err)
		}
		switch tok {
		case "data":
			if data != nil {
				return nil, nil, leftToSops("duplicate data")
			}
			var raw json.RawMessage
			data = new(string)
			// Decoding null into a string would leave it empty without an error.
			if err := dec.Decode(&raw); err != nil || len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, data) != nil {
				return nil, nil, leftToSops("data is not a string")
			}
		case "sops":
			if meta != nil {
				return nil, nil, leftToSops("duplicate sops")
			}
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return nil, nil, leftToSops("JSON: %v", err)
			}
			mdec := json.NewDecoder(bytes.NewReader(raw))
			mdec.DisallowUnknownFields()
			meta = new(metadata)
			if err := mdec.Decode(meta); err != nil {
				return nil, nil, leftToSops("metadata: %v", err)
			}
		default:
			return nil, nil, leftToSops("key %v besides data and sops", tok)
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, nil, leftToSops("JSON object does not end")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, leftToSops("content after the JSON object")
	}
	if data == nil || meta == nil {
		return nil, nil, leftToSops("data or sops missing")
	}
	return []item{{key: "data", value: *data}}, meta, nil
}

// loadDotenv reads a dotenv file as the SOPS dotenv store does, with the metadata flattened
// into sops_ entries.
func loadDotenv(blob []byte) ([]item, *metadata, error) {
	var items []item
	flat := map[string]string{}
	for line := range bytes.SplitSeq(blob, []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		if line[0] == '#' {
			items = append(items, item{value: string(line[1:]), comment: true})
			continue
		}
		key, value, ok := strings.Cut(string(line), "=")
		if !ok {
			return nil, nil, leftToSops("dotenv line without =")
		}
		value = strings.ReplaceAll(value, `\n`, "\n")
		if name, ok := strings.CutPrefix(key, "sops_"); ok {
			if _, dup := flat[name]; dup {
				return nil, nil, leftToSops("duplicate metadata %s", key)
			}
			flat[name] = value
			continue
		}
		items = append(items, item{key: key, value: value})
	}
	if len(flat) == 0 {
		return nil, nil, leftToSops("no sops metadata")
	}
	meta, err := unflattenMetadata(flat)
	return items, meta, err
}

// unflattenMetadata reads metadata flattened as SOPS does for dotenv, such as
// age__list_0__map_recipient.
func unflattenMetadata(flat map[string]string) (*metadata, error) {
	m := new(metadata)
	ages := map[int]*struct{ recipient, enc string }{}
	for name, value := range flat {
		switch name {
		case "lastmodified":
			m.LastModified = value
		case "mac":
			m.MAC = value
		case "version":
			m.Version = value
		case "unencrypted_suffix":
			m.UnencryptedSuffix = value
		case "encrypted_suffix":
			m.EncryptedSuffix = value
		case "unencrypted_regex":
			m.UnencryptedRegex = value
		case "encrypted_regex":
			m.EncryptedRegex = value
		case "unencrypted_comment_regex", "encrypted_comment_regex", "shamir_threshold":
			return nil, leftToSops("metadata %s", name)
		case "mac_only_encrypted":
			b, err := strconv.ParseBool(value)
			if err != nil && value != "" {
				return nil, leftToSops("mac_only_encrypted %q", value)
			}
			m.MACOnlyEncrypted = b
		default:
			if rest, ok := strings.CutPrefix(name, "age__list_"); ok {
				index, field, ok := strings.Cut(rest, "__map_")
				n, err := strconv.Atoi(index)
				if !ok || err != nil || n < 0 || (field != "recipient" && field != "enc") {
					return nil, leftToSops("metadata %s", name)
				}
				if ages[n] == nil {
					ages[n] = new(struct{ recipient, enc string })
				}
				if field == "recipient" {
					ages[n].recipient = value
				} else {
					ages[n].enc = value
				}
				continue
			}
			if slices.ContainsFunc(otherKeyTypes, func(k string) bool { return strings.HasPrefix(name, k+"__list_") }) {
				continue
			}
			return nil, leftToSops("metadata %s", name)
		}
	}
	indexes := make([]int, 0, len(ages))
	for n := range ages {
		indexes = append(indexes, n)
	}
	slices.Sort(indexes)
	for _, n := range indexes {
		m.Age = append(m.Age, struct {
			Recipient string `json:"recipient"`
			Enc       string `json:"enc"`
		}{ages[n].recipient, ages[n].enc})
	}
	return m, nil
}

// emitDotenv writes the plaintext as the SOPS dotenv store does.
func emitDotenv(items []item) []byte {
	var b bytes.Buffer
	for _, it := range items {
		if it.comment {
			b.WriteString("#" + it.value + "\n")
			continue
		}
		b.WriteString(it.key + "=" + strings.ReplaceAll(it.value, "\n", `\n`) + "\n")
	}
	return b.Bytes()
}

// nativeIdentities reads the age identities SOPS would find in env: SOPS_AGE_KEY, which may
// hold several per line, and the SOPS_AGE_KEY_FILE file. Plugin identities, encrypted
// identity files and SOPS_AGE_KEY_CMD are left to SOPS.
func nativeIdentities(env []string) ([]age.Identity, error) {
	if _, ok := lookupEnv(env, "SOPS_AGE_KEY_CMD"); ok {
		return nil, leftToSops("SOPS_AGE_KEY_CMD")
	}
	var ids []age.Identity
	if v, ok := lookupEnv(env, "SOPS_AGE_KEY"); ok {
		parsed, err := parseIdentities(v, true)
		if err != nil {
			return nil, err
		}
		ids = append(ids, parsed...)
	}
	if path, ok := lookupEnv(env, "SOPS_AGE_KEY_FILE"); ok {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, leftToSops("SOPS_AGE_KEY_FILE: %v", err)
		}
		parsed, err := parseIdentities(string(data), false)
		if err != nil {
			return nil, err
		}
		ids = append(ids, parsed...)
	}
	if len(ids) == 0 {
		return nil, leftToSops("no age identity in SOPS_AGE_KEY or SOPS_AGE_KEY_FILE")
	}
	return ids, nil
}

func parseIdentities(text string, severalPerLine bool) ([]age.Identity, error) {
	if strings.HasPrefix(text, "age-encryption") || strings.HasPrefix(text, "-----BEGIN AGE") {
		return nil, leftToSops("encrypted identity file")
	}
	var ids []age.Identity
	lines := bufio.NewScanner(strings.NewReader(text))
	for lines.Scan() {
		line := lines.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		words := []string{line}
		if severalPerLine {
			words = strings.Fields(line)
		}
		for _, w := range words {
			var id age.Identity
			var err error
			switch {
			case strings.HasPrefix(w, "AGE-SECRET-KEY-PQ-1"):
				id, err = age.ParseHybridIdentity(w)
			case strings.HasPrefix(w, "AGE-SECRET-KEY-1"):
				id, err = age.ParseX25519Identity(w)
			default:
				err = errors.New("unknown type")
			}
			if err != nil {
				return nil, leftToSops("identity: %v", err)
			}
			ids = append(ids, id)
		}
	}
	if err := lines.Err(); err != nil {
		return nil, leftToSops("identities: %v", err)
	}
	return ids, nil
}

// lookupEnv finds name in env as the process given env would: the last entry wins, and on
// Windows names ignore case.
func lookupEnv(env []string, name string) (string, bool) {
	for i := len(env) - 1; i >= 0; i-- {
		k, v, ok := strings.Cut(env[i], "=")
		if ok && (k == name || runtime.GOOS == "windows" && strings.EqualFold(k, name)) {
			return v, true
		}
	}
	return "", false
}
