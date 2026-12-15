package scan

import (
	"math"
	"path"
	"regexp"
	"strings"
)

// rulesVersion changes whenever a rule changes, so cached results from older rules are dropped.
const rulesVersion = "2"

// formatRule matches a credential by its published format.
type formatRule struct {
	id, description string
	confidence      Confidence
	// keywords: the line must contain one of them before the expression runs.
	keywords []string
	// re matches the credential; the group named "secret", if any, is the part reported.
	re *regexp.Regexp
}

var formatRules = []formatRule{
	{"age-secret-key", "age secret key", High, []string{"AGE-SECRET-KEY-"},
		regexp.MustCompile(`AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]{58}`)},
	{"private-key", "Private key", High, []string{"PRIVATE KEY"},
		regexp.MustCompile(`-----BEGIN[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----`)},
	{"github-token", "GitHub token", High, []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
		regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b`)},
	{"gitlab-token", "GitLab token", High, []string{"glpat-"},
		regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`)},
	{"aws-access-key-id", "AWS access key ID", High, []string{"AKIA", "ASIA"},
		regexp.MustCompile(`\b(?:AKIA|ASIA)[A-Z0-9]{16}\b`)},
	{"slack-token", "Slack token", High, []string{"xox"},
		regexp.MustCompile(`\bxox[abposr]-[0-9A-Za-z-]{10,}`)},
	{"slack-webhook", "Slack webhook URL", High, []string{"hooks.slack.com"},
		regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,}`)},
	{"stripe-key", "Stripe live key", High, []string{"_live_"},
		regexp.MustCompile(`\b[rs]k_live_[0-9A-Za-z]{20,}`)},
	{"google-api-key", "Google API key", High, []string{"AIza"},
		regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`)},
	{"anthropic-api-key", "Anthropic API key", High, []string{"sk-ant-"},
		regexp.MustCompile(`\bsk-ant-[a-z]+[0-9]*-[A-Za-z0-9_-]{20,}`)},
	{"openai-api-key", "OpenAI API key", High, []string{"sk-proj-", "sk-svcacct-", "sk-admin-", "T3BlbkFJ"},
		regexp.MustCompile(`\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})`)},
	{"npm-token", "npm token", High, []string{"npm_"},
		regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{"azure-storage-key", "Azure storage account key", High, []string{"AccountKey="},
		regexp.MustCompile(`AccountKey=(?P<secret>[A-Za-z0-9+/]{86}==)`)},
	{"jwt", "JSON Web Token", Medium, []string{"eyJ"},
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)},
	{"url-credentials", "Password in a URL", Medium, []string{"://"},
		regexp.MustCompile(`\b[A-Za-z][A-Za-z0-9+.-]{1,20}://[^\s:/@'"]{1,64}:(?P<secret>[^\s:/@'"]{3,128})@[^\s/'"]+`)},
}

// formatChecks reject matches that have a rule's shape but cannot be a working credential.
var formatChecks = map[string]func(string) bool{
	"age-secret-key":  validBech32,
	"url-credentials": plausibleValue,
}

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

var bech32Generator = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}

// validBech32 reports whether s carries a correct Bech32 (BIP 173) checksum, as every age key
// does. Placeholders such as AGE-SECRET-KEY-1QQQ… and mistyped or cut-off keys fail it.
func validBech32(s string) bool {
	s = strings.ToLower(s)
	sep := strings.LastIndexByte(s, '1')
	if sep < 1 || len(s)-sep-1 < 6 {
		return false
	}
	chk := uint32(1)
	mix := func(v byte) {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i, g := range bech32Generator {
			if top>>i&1 == 1 {
				chk ^= g
			}
		}
	}
	hrp := s[:sep]
	for i := range len(hrp) {
		mix(hrp[i] >> 5)
	}
	mix(0)
	for i := range len(hrp) {
		mix(hrp[i] & 31)
	}
	for i := sep + 1; i < len(s); i++ {
		v := strings.IndexByte(bech32Charset, s[i])
		if v < 0 {
			return false
		}
		mix(byte(v))
	}
	return chk == 1
}

// assignment matches name = value, name: value, name := value and name => value, quoted or not.
var assignment = regexp.MustCompile(`(?i)(?P<key>[a-z0-9_.\-]*(?:password|passwd|passphrase|pwd|secret|token|api[_.\-]?key|access[_.\-]?key|private[_.\-]?key|client[_.\-]?secret|credentials?|auth[_.\-]?key)[a-z0-9_.\-]*)["']?\s*(?::=|=>|=|:)\s*(?P<quote>["'` + "`" + `]?)(?P<secret>[^"'` + "`" + `\s,;{}()\[\]<>]+)`)

// xmlElement matches <Password>value</Password> and similar elements.
var xmlElement = regexp.MustCompile(`(?i)<(?P<key>[a-z0-9_.:\-]*(?:password|passwd|secret|token|apikey|api_key|accesskey|access_key)[a-z0-9_.:\-]*)>(?P<secret>[^<\s]+)</`)

// keyValueAttributes matches .NET appSettings: <add key="ClientSecret" value="..." />.
var keyValueAttributes = regexp.MustCompile(`(?i)key\s*=\s*"(?P<key>[^"]*(?:password|passwd|secret|token|apikey|api_key|accesskey|access_key)[^"]*)"\s+value\s*=\s*"(?P<secret>[^"]+)"`)

// nonSecretKey matches names that mention a secret but hold something else: its URL, file,
// length, policy or expiry.
var nonSecretKey = regexp.MustCompile(`(?i)(?:url|uri|path|file|files|dir|name|names|type|length|len|count|size|policy|hash|hashed|id|ids|env|header|field|endpoint|prompt|label|regex|pattern|format|expiry|expires|expiration|ttl|timeout|enabled|required|min|max|limit|mode|method|version|prefix|suffix|location|source|provider|kind|scope|scopes|placeholder|hint|reset|tokens|rotation|strength|validator|validation|ref|reference|keyref|vault|store|ext|extension|extensions)$`)

// fileLikeKey matches names that are file names, such as "secrets/token.txt" in a test table.
var fileLikeKey = regexp.MustCompile(`(?i)\.(?:txt|json|ya?ml|env|ini|xml|pem|crt|cer|pfx|p12|md|cfg|conf|config|toml|properties)$`)

// placeholders are values that stand in for a secret.
var placeholders = map[string]bool{
	"password": true, "passwd": true, "secret": true, "token": true, "null": true, "none": true, "nil": true,
	"true": true, "false": true, "undefined": true, "empty": true, "required": true, "optional": true, "string": true,
	"test": true, "testing": true, "todo": true, "tbd": true, "hidden": true, "default": true, "value": true,
	"pass": true, "pwd": true, "apikey": true, "api_key": true, "key": true, "foo": true, "bar": true, "baz": true,
	// permission levels and switches, as in a workflow's "id-token: write"
	"read": true, "write": true, "yes": true, "no": true, "on": true, "off": true, "enabled": true, "disabled": true,
}

var placeholderWords = []string{"example", "placeholder", "changeme", "change_me", "change-me", "your", "dummy", "sample", "redacted", "xxxx", "****", "...."}

// plausibleValue rejects values that are clearly not a secret: references, templates,
// placeholders, numbers and repeated characters.
func plausibleValue(value string) bool {
	if len(value) < 4 || len(value) > 512 {
		return false
	}
	lower := strings.ToLower(value)
	if placeholders[lower] {
		return false
	}
	if strings.ContainsAny(value[:1], "$%<@!&*~") || strings.Contains(value, "{{") || strings.Contains(value, "${") ||
		strings.Contains(value, "#{") || strings.HasPrefix(value, "ENC[") {
		return false
	}
	for _, w := range placeholderWords {
		if strings.Contains(lower, w) {
			return false
		}
	}
	allDigits, same := true, true
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			allDigits = false
		}
		if value[i] != value[0] {
			same = false
		}
	}
	return !allDigits && !same
}

// quotedToken and bareToken find candidates for the entropy check: long runs of the
// characters that keys and tokens are written in.
var (
	quotedToken = regexp.MustCompile(`["'` + "`" + `](?P<secret>[A-Za-z0-9+/=_\-]{20,})["'` + "`" + `]`)
	bareToken   = regexp.MustCompile(`(?:=|:)\s*(?P<secret>[A-Za-z0-9+/=_\-]{20,})\s*$`)
	uuidLike    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	pathLike    = regexp.MustCompile(`^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+/?$`)
)

// hashContext marks lines whose long strings are checksums, IDs or public keys.
var hashContext = []string{"sha", "hash", "checksum", "digest", "integrity", "commit", "etag", "revision", "uuid", "guid",
	"fingerprint", "thumbprint", "public", "pubkey", "nonce", "version", "resolved"}

// randomLooking reports whether a token reads like a generated key rather than a word,
// identifier, path or checksum.
func randomLooking(token, lowerLine string) bool {
	token = strings.TrimRight(token, "=")
	// Base64 pads only at the end: an inner "=" is an assignment such as NAME=value.
	if len(token) < 20 || strings.Contains(token, "=") || uuidLike.MatchString(token) || pathLike.MatchString(token) {
		return false
	}
	for _, w := range hashContext {
		if strings.Contains(lowerLine, w) {
			return false
		}
	}
	var upper, lower, digit, hexOnly = false, false, false, true
	for _, r := range token {
		switch {
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= '0' && r <= '9':
			digit = true
		}
		if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
			hexOnly = false
		}
	}
	limit := math.Min(4.2, 0.85*math.Log2(float64(len(token))))
	if hexOnly {
		// SHA-1, SHA-256 and SHA-512 digests: checksums and commit IDs, not keys.
		if len(token) == 40 || len(token) == 64 || len(token) == 128 {
			return false
		}
		return len(token) >= 32 && digit && (upper || lower) && entropy(token) >= math.Min(3.3, limit)
	}
	return upper && lower && digit && entropy(token) >= limit
}

// entropy is the Shannon entropy of s in bits per character.
func entropy(s string) float64 {
	counts := map[rune]int{}
	for _, r := range s {
		counts[r]++
	}
	var h float64
	n := float64(len(s))
	for _, c := range counts {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// codeExtensions are languages whose secret values must be quoted literals: unquoted values
// there are variables or function calls.
var codeExtensions = map[string]bool{
	".go": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".jsx": true, ".py": true, ".rb": true,
	".java": true, ".kt": true, ".kts": true, ".cs": true, ".fs": true, ".vb": true, ".php": true, ".swift": true, ".rs": true,
	".c": true, ".h": true, ".cc": true, ".cpp": true, ".hpp": true, ".scala": true, ".dart": true, ".lua": true, ".pl": true,
	".r": true, ".sh": true, ".bash": true, ".zsh": true, ".ps1": true, ".psm1": true, ".groovy": true, ".ex": true, ".exs": true,
}

// skippedNames are generated files full of hashes: lockfiles, minified code and source maps.
var skippedNames = map[string]bool{
	"package-lock.json": true, "npm-shrinkwrap.json": true, "yarn.lock": true, "pnpm-lock.yaml": true, "go.sum": true,
	"cargo.lock": true, "composer.lock": true, "gemfile.lock": true, "poetry.lock": true, "pipfile.lock": true,
	"packages.lock.json": true, "bun.lockb": true, "flake.lock": true,
}

var skippedExtensions = map[string]bool{
	".lock": true, ".map": true, ".svg": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
	".ico": true, ".pdf": true, ".zip": true, ".gz": true, ".tgz": true, ".tar": true, ".7z": true, ".exe": true, ".dll": true,
	".so": true, ".dylib": true, ".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true, ".mp3": true,
	".mp4": true, ".mov": true, ".bin": true, ".class": true, ".jar": true, ".pyc": true, ".snk": true,
}

// testPath reports test code and fixtures, where values assigned to names such as password are
// usually sample data.
func testPath(p string) bool {
	lower := "/" + strings.ToLower(p)
	for _, dir := range []string{"/test/", "/tests/", "/testdata/", "/fixtures/", "/__tests__/", "/spec/"} {
		if strings.Contains(lower, dir) {
			return true
		}
	}
	base := path.Base(lower)
	return strings.Contains(base, "_test.") || strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") ||
		strings.HasPrefix(base, "test_")
}

// skipByName reports files that are not worth reading.
func skipByName(p string) bool {
	base := strings.ToLower(path.Base(p))
	return skippedNames[base] || skippedExtensions[path.Ext(base)] ||
		strings.HasSuffix(base, ".min.js") || strings.HasSuffix(base, ".min.css")
}
