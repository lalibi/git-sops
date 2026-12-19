package sopsx

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"filippo.io/age"
)

var (
	dotenvTypes = Types{"dotenv", "dotenv"}
	binaryTypes = Types{"binary", "json"}
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "native", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func fixtureEnv() []string {
	return []string{"SOPS_AGE_KEY_FILE=" + filepath.Join("testdata", "native", "identity.txt")}
}

func TestDecryptNativePrintsWhatSopsPrints(t *testing.T) {
	cases := map[string]Types{
		"basic.env":              dotenvTypes,
		"two-recipients.env":     dotenvTypes,
		"encrypted-regex.env":    dotenvTypes,
		"unencrypted-regex.env":  dotenvTypes,
		"encrypted-suffix.env":   dotenvTypes,
		"mac-only-encrypted.env": dotenvTypes,
		"random.bin":             binaryTypes,
		"crlf.txt":               binaryTypes,
		"empty.bin":              binaryTypes,
	}
	for name, types := range cases {
		got, err := decryptNative(types, fixture(t, name+".enc"), fixtureEnv())
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if want := fixture(t, name+".want"); !bytes.Equal(got, want) {
			t.Errorf("%s: got\n%q\nsops printed\n%q", name, got, want)
		}
	}
}

func TestDecryptNativeReadsSeveralIdentitiesFromSopsAgeKey(t *testing.T) {
	var keys []string
	for _, name := range []string{"identity.txt", "hybrid-identity.txt"} {
		for line := range strings.SplitSeq(string(fixture(t, name)), "\n") {
			if strings.HasPrefix(line, "AGE-SECRET-KEY-") {
				keys = append(keys, strings.TrimSpace(line))
			}
		}
	}
	env := []string{"SOPS_AGE_KEY=" + strings.Join(keys, " ")}
	for _, name := range []string{"hybrid.env", "basic.env"} {
		got, err := decryptNative(dotenvTypes, fixture(t, name+".enc"), env)
		if err != nil || !bytes.Equal(got, fixture(t, name+".want")) {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

func TestDecryptNativeLeavesEverythingElseToSops(t *testing.T) {
	basic := string(fixture(t, "basic.env.enc"))
	binary := string(fixture(t, "random.bin.enc"))
	firstValue := regexp.MustCompile(`DB_USER=ENC\[AES256_GCM,data:([^,]+)`)
	flipped := firstValue.ReplaceAllStringFunc(basic, func(s string) string {
		last := s[len(s)-1]
		if last == 'A' {
			return s[:len(s)-1] + "B"
		}
		return s[:len(s)-1] + "A"
	})
	if flipped == basic {
		t.Fatal("the fixture changed shape")
	}
	cases := []struct {
		name  string
		types Types
		blob  string
		env   []string
	}{
		{"encrypted comment regex", dotenvTypes, string(fixture(t, "comment-regex.env.enc")), nil},
		{"no identity for the file", dotenvTypes, string(fixture(t, "other-key.env.enc")), nil},
		{"a value fails authentication", dotenvTypes, flipped, nil},
		{"a line is missing", dotenvTypes, regexp.MustCompile(`(?m)^DB_USER=.*\n`).ReplaceAllString(basic, ""), nil},
		{"lines are swapped", dotenvTypes, swapLines(basic, "DB_USER=", "DB_PASSWORD="), nil},
		{"a value is plaintext", dotenvTypes, regexp.MustCompile(`(?m)^DB_USER=.*$`).ReplaceAllString(basic, "DB_USER=admin"), nil},
		{"a value has another type", dotenvTypes, strings.Replace(basic, ",type:str]\nDB_PASSWORD", ",type:int]\nDB_PASSWORD", 1), nil},
		{"lastmodified changed", dotenvTypes, regexp.MustCompile(`sops_lastmodified=\d{4}`).ReplaceAllString(basic, "sops_lastmodified=1999"), nil},
		{"MAC missing", dotenvTypes, regexp.MustCompile(`(?m)^sops_mac=.*\n`).ReplaceAllString(basic, ""), nil},
		{"key groups", dotenvTypes, basic + "sops_shamir_threshold=2\n", nil},
		{"unknown metadata", dotenvTypes, basic + "sops_something_new=1\n", nil},
		{"carriage returns", dotenvTypes, strings.ReplaceAll(basic, "\n", "\r\n"), nil},
		{"line without =", dotenvTypes, "JUST_A_WORD\n" + basic, nil},
		{"no metadata", dotenvTypes, "A=b\n", nil},
		{"another key in the envelope", binaryTypes, strings.Replace(binary, `"sops":`, `"extra": "x", "sops":`, 1), nil},
		{"null data", binaryTypes, regexp.MustCompile(`"data": "[^"]*"`).ReplaceAllString(binary, `"data": null`), nil},
		{"content after the envelope", binaryTypes, binary + "{}", nil},
		{"unknown metadata in the envelope", binaryTypes, strings.Replace(binary, `"sops": {`, `"sops": {"surprise": 1, `, 1), nil},
		{"structured JSON", Types{"json", "json"}, binary, nil},
		{"plugin identity", dotenvTypes, basic, []string{"SOPS_AGE_KEY=AGE-PLUGIN-YUBIKEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQ"}},
		{"key command", dotenvTypes, basic, append(fixtureEnv(), "SOPS_AGE_KEY_CMD=print-key")},
		{"encrypted identity", dotenvTypes, basic, []string{"SOPS_AGE_KEY=-----BEGIN AGE ENCRYPTED FILE-----"}},
		{"no identity at all", dotenvTypes, basic, []string{}},
	}
	for _, c := range cases {
		env := c.env
		if env == nil {
			env = fixtureEnv()
		}
		if got, err := decryptNative(c.types, []byte(c.blob), env); !errors.Is(err, errLeftToSops) {
			t.Errorf("%s: must be left to SOPS, got %q, %v", c.name, got, err)
		} else {
			t.Logf("%-32s %v", c.name, err)
		}
	}
}

func swapLines(s, a, b string) string {
	lines := strings.Split(s, "\n")
	var i, j int
	for k, l := range lines {
		switch {
		case strings.HasPrefix(l, a):
			i = k
		case strings.HasPrefix(l, b):
			j = k
		}
	}
	lines[i], lines[j] = lines[j], lines[i]
	return strings.Join(lines, "\n")
}

func TestClientDecryptsWithoutSopsAndFallsBackToIt(t *testing.T) {
	t.Setenv("SOPS_AGE_KEY_FILE", filepath.Join("testdata", "native", "identity.txt"))
	missing := &Client{Exe: filepath.Join(t.TempDir(), "no-sops-here")}

	got, err := missing.Decrypt("secrets/basic.env", fixture(t, "basic.env.enc"))
	if err != nil || !bytes.Equal(got, fixture(t, "basic.env.want")) {
		t.Fatalf("a known shape must decrypt without SOPS: %q, %v", got, err)
	}
	if _, err := missing.Decrypt("secrets/comment-regex.env", fixture(t, "comment-regex.env.enc")); err == nil {
		t.Fatal("an unknown shape must start SOPS, which is missing here")
	}
	t.Setenv(NativeDecryptEnv, "0")
	if _, err := missing.Decrypt("secrets/basic.env", fixture(t, "basic.env.enc")); err == nil {
		t.Fatalf("%s=0 must start SOPS for every file", NativeDecryptEnv)
	}
}

// TestDecryptNativeAgreesWithSops encrypts generated files with the installed SOPS and checks
// that native decryption prints what `sops decrypt` prints.
func TestDecryptNativeAgreesWithSops(t *testing.T) {
	exe, err := Find()
	if err != nil {
		t.Skip("sops is not installed")
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "keys.txt")
	if err := os.WriteFile(keyFile, []byte(id.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "SOPS_AGE_KEY_FILE="+keyFile)
	sops := func(stdin []byte, args ...string) []byte {
		t.Helper()
		cmd := exec.Command(exe, args...)
		cmd.Env, cmd.Stdin, cmd.Dir = env, bytes.NewReader(stdin), t.TempDir()
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("sops %v: %v\n%s", args, err, stderr.String())
		}
		return out
	}

	rng := rand.New(rand.NewPCG(1, 2))
	for i := range 12 {
		types, plain := dotenvTypes, randomDotenv(rng)
		if i%3 == 2 {
			types, plain = binaryTypes, randomBytes(rng)
		}
		args := []string{"--age", id.Recipient().String(), "--input-type", types.Plain, "--output-type", types.Encrypted}
		switch i % 4 {
		case 1:
			args = append(args, "--encrypted-regex", "^[A-M]")
		case 3:
			args = append(args, "--unencrypted-suffix", "_PUB")
		}
		blob := sops(plain, append([]string{"encrypt", "--filename-override", fmt.Sprintf("f%d", i)}, args...)...)
		want := sops(blob, "decrypt", "--filename-override", fmt.Sprintf("f%d", i), "--input-type", types.Encrypted, "--output-type", types.Plain)
		got, err := decryptNative(types, blob, env)
		if err != nil {
			t.Fatalf("file %d: %v\n%s", i, err, blob)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("file %d: got\n%q\nsops printed\n%q", i, got, want)
		}
	}
}

func randomDotenv(rng *rand.Rand) []byte {
	const keyChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789"
	values := []string{"", "plain", "with spaces", "a=b", "ünïcødé €", `line\nbreak`, "trailing ", "#hash", "'quoted'", `"double"`, "\ttab"}
	var b strings.Builder
	for range 1 + rng.IntN(12) {
		switch rng.IntN(6) {
		case 0:
			b.WriteString("# a comment " + values[rng.IntN(len(values))] + "\n")
		case 1:
			b.WriteString("\n")
		default:
			key := make([]byte, 1+rng.IntN(8))
			for k := range key {
				key[k] = keyChars[rng.IntN(len(keyChars))]
			}
			if rng.IntN(4) == 0 {
				key = append(key, "_PUB"...)
			}
			b.WriteString(string(key) + "=" + values[rng.IntN(len(values))] + "\n")
		}
	}
	return []byte(b.String() + "LAST=1\n")
}

func randomBytes(rng *rand.Rand) []byte {
	data := make([]byte, rng.IntN(2000))
	for i := range data {
		data[i] = byte(rng.Uint32())
	}
	return data
}
