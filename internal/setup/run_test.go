package setup

import (
	"strings"
	"testing"
)

func TestSecretEnv(t *testing.T) {
	cases := []struct {
		path, plain, want string
	}{
		{"app.env", "# comment\nDB=postgres://u:p@h/db?a=b\n\nEMPTY=\r\nSPACED= x \n", "DB=postgres://u:p@h/db?a=b|EMPTY=|SPACED= x "},
		{"appsettings.json", `{"ConnectionStrings":{"Default":"Server=x;Password=y"},"Retries":3,"Feature":{"On":true,"Off":null},"Hosts":["a","b"]}`,
			"ConnectionStrings__Default=Server=x;Password=y|Retries=3|Feature__On=true|Feature__Off=|Hosts__0=a|Hosts__1=b"},
		{"config.yaml", "db:\n  password: \"s3cret\"\n  port: 5432\nlist: [x, y]\nnone: ~\nbase: &b v\nref: *b\n", "db__password=s3cret|db__port=5432|list__0=x|list__1=y|none=|base=v|ref=v"},
		{"multi.yml", "a: 1\n---\nb: 2\n", "a=1|b=2"},
		{"c.ini", "top = 1\n[db]\npassword = p = q\n; note\n", "top=1|db__password=p = q"},
	}
	for _, c := range cases {
		pairs, err := SecretEnv(c.path, []byte(c.plain))
		if err != nil {
			t.Fatalf("%s: %v", c.path, err)
		}
		var got []string
		for _, kv := range pairs {
			got = append(got, kv[0]+"="+kv[1])
		}
		if strings.Join(got, "|") != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.path, strings.Join(got, "|"), c.want)
		}
	}
}

func TestSecretEnvRejects(t *testing.T) {
	for path, plain := range map[string]string{
		"cert.pfx":  "binary",
		"bad.env":   "NOT A PAIR\n",
		"nul.env":   "A=x\x00y\n",
		"keys.json": `{"a=b":"x"}`,
		"list.json": `"just a string"`,
	} {
		if _, err := SecretEnv(path, []byte(plain)); err == nil {
			t.Errorf("%s: expected an error", path)
		}
	}
}
