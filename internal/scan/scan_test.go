package scan

import (
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
)

// Fake credentials are assembled or generated at run time, so this file never holds one in a
// scannable form and cannot trip a push protection or this scanner.
func fake(parts ...string) string { return strings.Join(parts, "") }

func rules(findings []Finding) []string {
	var ids []string
	for _, f := range findings {
		ids = append(ids, f.Rule)
	}
	return ids
}

func TestFormats(t *testing.T) {
	random36 := strings.Repeat("aB3dE", 7) + "x"
	cases := []struct{ name, line, rule string }{
		{"private key", fake("-----BEGIN ", "OPENSSH PRIVATE KEY-----"), "private-key"},
		{"github", fake(`token: "gh`, "p_", random36, `"`), "github-token"},
		{"aws", fake("aws_id = AK", "IA", "ABCDEFGHIJKLMNOP"), "aws-access-key-id"},
		{"slack", fake("xox", "b-", "1234567890-abcdefghij"), "slack-token"},
		{"stripe", fake("sk", "_live_", "abcdefghijklmnopqrstuvwx"), "stripe-key"},
		{"google", fake("AI", "za", strings.Repeat("Ab1_-", 7)), "google-api-key"},
		{"anthropic", fake("sk-", "ant-", "api03-", strings.Repeat("Ab1", 10)), "anthropic-api-key"},
		{"url", fake("postgres://app:", "s3cr3tPass", "@db.internal:5432/app"), "url-credentials"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Content("config.yaml", []byte(c.line+"\n"))
			if len(got) != 1 || got[0].Rule != c.rule {
				t.Fatalf("Content(%q) = %v, want one %s", c.line, rules(got), c.rule)
			}
			if strings.Contains(got[0].Redacted, c.line[len(c.line)/2:]) {
				t.Errorf("redacted value %q shows too much", got[0].Redacted)
			}
		})
	}
}

func TestAgeKeysNeedAValidChecksum(t *testing.T) {
	x25519, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	isAgeKey := func(line string) bool {
		return slices.Contains(rules(Content("keys.txt", []byte(line+"\n"))), "age-secret-key")
	}
	for _, key := range []string{x25519.String(), hybrid.String()} {
		if !isAgeKey("  " + key) {
			t.Errorf("a generated key %s… is not reported", key[:20])
		}
		got := Content("keys.txt", []byte(key))
		if len(got) == 1 && strings.Contains(got[0].Redacted, key[len(key)/2:]) {
			t.Errorf("redacted value %q shows too much", got[0].Redacted)
		}
		// Bech32 detects any single wrong character: such a key cannot be used.
		last := byte('Q')
		if key[len(key)-1] == last {
			last = 'P'
		}
		if isAgeKey(key[:len(key)-1] + string(last)) {
			t.Errorf("a key with a broken checksum is reported")
		}
	}
	for _, placeholder := range []string{
		fake("AGE-SECRET-KEY-", "1", strings.Repeat("Q", 58)),
		fake("AGE-SECRET-KEY-", "1", strings.Repeat("QPZRY9X8GF", 5), "2TVDW0S3"),
	} {
		if isAgeKey(placeholder) {
			t.Errorf("placeholder %s… is reported", placeholder[:20])
		}
	}
}

func TestAssignments(t *testing.T) {
	found := []struct{ file, text string }{
		{"appsettings.json", `{ "Smtp": { "Password": "hunter22" } }`},
		{"app.env", `DB_PASSWORD=hunter22`},
		{"values.yaml", `  apiKey: q8Lr2mVx`},
		{"web.config", `<Password>hunter22</Password>`},
		{"web.config", `<add key="ClientSecret" value="q8Lr2mVx" />`},
		{"app.ini", `pwd = hunter22`},
		{"main.go", `password := "hunter22"`},
		{"conn.txt", `Server=db;Database=app;User Id=sa;Password=hunter22;`},
	}
	for _, c := range found {
		got := Content(c.file, []byte(c.text))
		if len(got) == 0 {
			t.Errorf("%s: %q: no finding", c.file, c.text)
			continue
		}
		if got[0].Rule != "generic-secret" || got[0].Confidence != "medium" {
			t.Errorf("%s: %q: %+v", c.file, c.text, got[0])
		}
	}

	notFound := []struct{ file, text string }{
		{"main.go", `password := os.Getenv("DB_PASSWORD")`},
		{"app.ts", `const token = await getToken();`},
		{"app.env", `DB_PASSWORD=${DB_PASSWORD}`},
		{"values.yaml", `password: "{{ .Values.db.password }}"`},
		{"appsettings.json", `{ "PasswordLength": 12, "TokenUrl": "https://login/token" }`},
		{"appsettings.json", `{ "Password": "" , "Secret": "changeme", "ApiKey": "<your-api-key>" }`},
		{"app.env", `SECRET_KEY_FILE=/run/secrets/key`},
		{"deploy.yaml", `secretName: db-credentials`},
		{"app.env", `TOKEN_TTL=3600`},
		{"README.md", `Set the password in your environment.`},
		{"sops.yaml", `password: ENC[AES256_GCM,data:abc,type:str]`},
		{"release.yml", `      id-token: write`},
		{"agekey.go", `const PassphraseExt = ".age"`},
		{"files.json", `{"secrets/token.txt": "unlocked-secret"}`},
	}
	for _, c := range notFound {
		if got := Content(c.file, []byte(c.text)); len(got) > 0 {
			t.Errorf("%s: %q: unexpected %+v", c.file, c.text, got)
		}
	}
}

func TestRandomStrings(t *testing.T) {
	key := "q7Lr2mVxZ9kP4tWs8bNc3hJd"
	if got := Content("settings.json", []byte(`{"signing": "`+key+`"}`)); len(got) != 1 || got[0].Rule != "high-entropy-string" || got[0].Confidence != "low" {
		t.Fatalf("random key: %+v", got)
	}
	ignored := []string{
		`{"commit": "3f2c1e9a8b7d6c5e4f3a2b1c0d9e8f7a6b5c4d3e"}`,
		`{"id": "123e4567-e89b-12d3-a456-426614174000"}`,
		`{"module": "src/components/button/index"}`,
		`{"name": "ThisIsALongIdentifierWithoutDigits"}`,
		`"integrity": "sha512-q7Lr2mVxZ9kP4tWs8bNc3hJdq7Lr2mVxZ9kP4tWs8bNc3hJd"`,
		"| Windows/amd64 | 36 | `a4a9a398858fe8b2ef72d9686d930bf7c5cece9be74ad83ac3b53cfdd70e6b1c` |",
		"`DB_PASSWORD=hunter22secret`",
	}
	for _, text := range ignored {
		for _, f := range Content("data.json", []byte(text)) {
			if f.Rule == "high-entropy-string" {
				t.Errorf("%q: unexpected %+v", text, f)
			}
		}
	}
}

func TestAllowMarkersAndPositions(t *testing.T) {
	content := strings.Join([]string{
		`DB_PASSWORD=hunter22 # git-sops:allow`,
		`# git-sops:allow-next-line`,
		`API_TOKEN=hunter22`,
		`ÄÖ_PASSWORD="hunter22"`,
	}, "\r\n")
	got := Content("app.env", []byte(content))
	if len(got) != 1 {
		t.Fatalf("findings = %+v", got)
	}
	f := got[0]
	// Ä and Ö are one UTF-16 unit each, two bytes each in UTF-8.
	if f.Line != 4 || f.Column != 14 || f.EndColumn != 22 {
		t.Errorf("position = line %d, columns %d-%d", f.Line, f.Column, f.EndColumn)
	}
	if f.Redacted != "hu******" {
		t.Errorf("redacted = %q", f.Redacted)
	}
}

func TestOneFindingPerValue(t *testing.T) {
	// The token matches its format, the name rule and the entropy rule: report it once.
	line := fake(`GITHUB_TOKEN="gh`, "p_", strings.Repeat("aB3dE", 7), `x"`)
	got := Content("ci.env", []byte(line))
	if len(got) != 1 || got[0].Rule != "github-token" {
		t.Fatalf("findings = %v", rules(got))
	}
}

func TestTestFilesLowerNameBasedFindings(t *testing.T) {
	text := []byte("DB_PASSWORD=hunter22\n" + fake("NPM=np", "m_", strings.Repeat("aB3dE6", 6)) + "\n")
	for _, p := range []string{"cmd/app_test.go.env", "tests/fixtures/app.env", "web/login.spec.env", "testdata/app.env"} {
		got := Content(p, text)
		if len(got) != 2 || got[0].Confidence != "low" || got[1].Confidence != "high" {
			t.Errorf("%s: %+v", p, got)
		}
	}
	if got := Content("config/app.env", text); len(got) != 2 || got[0].Confidence != "medium" {
		t.Errorf("config/app.env: %+v", got)
	}
}

func TestSkipByName(t *testing.T) {
	for _, p := range []string{"web/package-lock.json", "go.sum", "dist/app.min.js", "logo.svg", "img/a.PNG"} {
		if !skipByName(p) {
			t.Errorf("%s should be skipped", p)
		}
	}
	for _, p := range []string{"appsettings.json", ".env", "src/app.ts"} {
		if skipByName(p) {
			t.Errorf("%s should be scanned", p)
		}
	}
}
