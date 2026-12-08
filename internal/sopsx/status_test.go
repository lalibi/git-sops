package sopsx

import (
	"fmt"
	"strings"
	"testing"

	"filippo.io/age"
)

// TestNativeStatusAgreesWithSops compares the native classification with `sops filestatus` on real
// ciphertext and on damaged metadata. Whenever nativeStatus claims to be sure, SOPS must agree.
func TestNativeStatusAgreesWithSops(t *testing.T) {
	exe, err := Find()
	if err != nil {
		t.Skip("requires sops")
	}
	c := &Client{Exe: exe, Dir: t.TempDir()}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	recipient := id.Recipient().String()
	encrypt := func(path, plain string) string {
		t.Helper()
		types := TypesFor(path)
		out, err := c.run([]byte(plain), "encrypt", "--age", recipient, "--filename-override", path,
			"--input-type", types.Plain, "--output-type", types.Encrypted)
		if err != nil {
			t.Fatalf("encrypt %s: %v", path, err)
		}
		return string(out)
	}

	type sample struct {
		path, content string
		mustBeSure    bool
	}
	var corpus []sample
	add := func(path, content string, sure bool) { corpus = append(corpus, sample{path, content, sure}) }

	// Real ciphertext must take the fast path.
	real := map[string]string{
		"a.json":   `{"pw":"x","n":1}`,
		"a.yaml":   "a: 1\nb: [x, y]\n",
		"m.yaml":   "a: 1\n---\nb: 2\n",
		"a.env":    "PW=x\nOTHER=y\n",
		"a.bin":    "bin\x00data",
		"sops.txt": "sops mac",
	}
	for path, plain := range real {
		cipher := encrypt(path, plain)
		add(path, cipher, true)
		// Damage the metadata one field at a time.
		for _, field := range []string{"mac", "lastmodified", "version", "recipient", "unencrypted_suffix"} {
			for _, line := range strings.Split(cipher, "\n") {
				if strings.Contains(line, field) && !strings.Contains(line, "ENC[") || strings.Contains(line, field) && field == "mac" {
					add(path, strings.Replace(cipher, line+"\n", "", 1), false)
					break
				}
			}
		}
	}
	add("plain.json", `{"pw":"sops mac"}`, true)
	add("plain.yaml", "pw: sops mac\n", true)
	add("plain.env", "PW=sops mac\n", true)
	add("plain.bin", "no metadata here", true)
	add("c.ini", encrypt("c.ini", "[s]\npw = x\n"), false)

	age := `"age":[{"recipient":"age1x","enc":"e"}],`
	lm := `"lastmodified":"2026-12-08T12:36:44Z",`
	json := func(name, meta string) { add(name+".json", fmt.Sprintf(`{"pw":"x","sops":{%s}}`, meta), false) }
	json("full", age+lm+`"mac":"ENC[x]","version":"3.13.3"`)
	json("nokeys", lm+`"mac":"ENC[x]","version":"3.13.3"`)
	json("macempty", age+lm+`"mac":"","version":"3.13.3"`)
	json("nomac", age+lm+`"version":"3.13.3"`)
	json("nover", age+lm+`"mac":"ENC[x]"`)
	json("vernum", age+lm+`"mac":"ENC[x]","version":3`)
	json("macnum", age+lm+`"mac":5,"version":"3.13.3"`)
	json("badlm", age+`"lastmodified":"yesterday","mac":"ENC[x]","version":"3.13.3"`)
	json("lmoffset", age+`"lastmodified":"2026-12-08T14:36:44+02:00","mac":"ENC[x]","version":"3.13.3"`)
	json("tworules", age+lm+`"mac":"ENC[x]","version":"3.13.3","encrypted_regex":"a","unencrypted_suffix":"_u"`)
	json("extra", age+lm+`"mac":"ENC[x]","version":"3.13.3","bogus":1`)
	json("badage", `"age":"x",`+lm+`"mac":"ENC[x]","version":"3.13.3"`)
	json("ageemptyobj", `"age":[{}],`+lm+`"mac":"ENC[x]","version":"3.13.3"`)
	json("pgp", `"pgp":[{"fp":"A","enc":"e","created_at":"2026-12-08T12:36:44Z"}],`+lm+`"mac":"ENC[x]","version":"3.13.3"`)
	json("keygroups", `"key_groups":[{"age":[{"recipient":"age1x","enc":"e"}]}],`+lm+`"mac":"ENC[x]","version":"3.13.3"`)
	json("unknownbackend", `"foo":[{"a":"b"}],`+lm+`"mac":"ENC[x]","version":"3.13.3"`)
	json("nested", age+lm+`"mac":"ENC[x]","version":"3.13.3","unencrypted_suffix":["x"]`)
	add("empty.json", `{"pw":"x","sops":{}}`, true)
	add("null.json", `{"pw":"x","sops":null,"mac":1}`, false)
	add("dup.json", `{"sops":{"mac":"ENC[x]"},"sops":{}}`, false)
	add("array.json", `[{"sops":{"mac":"x"}}]`, false)
	add("trailing.json", `{"pw":"x","sops":{`+age+lm+`"mac":"ENC[x]","version":"3.13.3"}} {}`, false)

	meta := "sops:\n    age:\n        - recipient: age1x\n          enc: e\n    lastmodified: \"2026-12-08T12:36:43Z\"\n    mac: ENC[x]\n    version: 3.13.3\n"
	add("second-missing.yaml", "a: 1\n"+meta+"---\nb: 2\n", false)
	add("first-missing.yaml", "a: 1\n---\nb: 2\n"+meta, false)
	add("unquoted-time.yaml", strings.Replace(meta, `"2026-12-08T12:36:43Z"`, "2026-12-08T12:36:43Z", 1), false)
	add("alias.yaml", "x: &r age1x\n"+strings.Replace(meta, "recipient: age1x", "recipient: *r", 1), false)
	add("scalar.yaml", "a: 1\nsops: mac\n", false)

	env := "sops_age__list_0__map_recipient=age1x\nsops_age__list_0__map_enc=e\nsops_lastmodified=2026-12-08T12:36:44Z\nsops_mac=ENC[x]\nsops_version=3.13.3\n"
	add("ok.env", "PW=x\n"+env, false)
	add("nokeys.env", "PW=x\nsops_lastmodified=2026-12-08T12:36:44Z\nsops_mac=ENC[x]\nsops_version=3.13.3\n", false)
	add("gap.env", strings.ReplaceAll(env, "list_0", "list_1"), false)
	add("crlf.env", strings.ReplaceAll("PW=x\n"+env, "\n", "\r\n"), false)
	add("badline.env", "PW=x\nnot a pair\n"+env, false)

	decided := map[bool]int{}
	for _, s := range corpus {
		format := TypesFor(s.path).Encrypted
		native, sure := nativeStatus(format, []byte(s.content))
		if s.mustBeSure && !sure {
			t.Errorf("%s: SOPS output must be classified without starting SOPS", s.path)
		}
		if !sure {
			t.Logf("%-22s left to sops filestatus", s.path)
			continue
		}
		decided[native]++
		want := c.fileStatus(format, s.path, []byte(s.content))
		t.Logf("%-22s native %-5v sops %v", s.path, native, want)
		if native != want {
			t.Errorf("%s: native status %v, sops filestatus %v\n%s", s.path, native, want, s.content)
		}
	}
	// Keep the comparison meaningful: both answers must come from the fast path for several samples.
	if decided[true] < 8 || decided[false] < 8 {
		t.Errorf("too few native decisions to compare: %v", decided)
	}
}
