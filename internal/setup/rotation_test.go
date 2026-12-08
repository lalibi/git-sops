package setup

import (
	"slices"
	"testing"

	"github.com/lalibi/git-sops/internal/config"
)

func TestEncryptedNamesSkipsMetadataAndPlaintextValues(t *testing.T) {
	cases := map[string]struct {
		cipher string
		want   []string
	}{
		"app.env":  {"DB_PASSWORD=ENC[AES256_GCM,data:x]\nLOG_LEVEL_unencrypted=debug\nsops_mac=ENC[AES256_GCM,data:y]\nsops_version=3.10.2\n", []string{"DB_PASSWORD"}},
		"db.json":  {`{"ConnectionStrings": {"Default": "ENC[AES256_GCM,data:x]"}, "Port": "ENC[AES256_GCM,data:z]", "sops": {"mac": "ENC[AES256_GCM,data:y]", "version": "3.10.2"}}`, []string{"ConnectionStrings__Default", "Port"}},
		"db.yaml":  {"hosts:\n  - ENC[AES256_GCM,data:x]\nsops:\n  mac: ENC[AES256_GCM,data:y]\n", []string{"hosts__0"}},
		"cert.pem": {`{"data": "ENC[AES256_GCM,data:x]", "sops": {}}`, nil},
	}
	for path, c := range cases {
		if got := encryptedNames(path, []byte(c.cipher)); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", path, got, c.want)
		}
	}
}

func TestReplaceMembersSwapsTheKeyInEveryGroupAndKeepsItsName(t *testing.T) {
	m := &config.Managed{
		Groups:         map[string][]string{config.DefaultGroup: {"age1old", "age1bob"}, "ops": {"age1old"}, "dev": {"age1bob"}},
		RecipientNames: map[string]string{"age1old": "Alice"},
	}
	if !replaceMembers(m, []string{"age1old"}, "age1new") {
		t.Fatal("groups listing the old key must change")
	}
	want := map[string][]string{config.DefaultGroup: config.UniqueRecipients([]string{"age1new", "age1bob"}), "ops": {"age1new"}, "dev": {"age1bob"}}
	for g, keys := range want {
		if !slices.Equal(m.Groups[g], keys) {
			t.Errorf("group %s = %v, want %v", g, m.Groups[g], keys)
		}
	}
	if m.RecipientNames["age1new"] != "Alice" || m.RecipientNames["age1old"] != "" {
		t.Errorf("names = %v", m.RecipientNames)
	}
	if replaceMembers(m, []string{"age1old"}, "age1new") {
		t.Error("nothing is left to replace")
	}
}
