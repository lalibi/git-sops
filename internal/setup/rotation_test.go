package setup

import (
	"slices"
	"testing"
)

func TestEncryptedNamesSkipsMetadataAndPlaintextValues(t *testing.T) {
	cases := map[string]struct {
		cipher string
		want   []string
	}{
		"app.env": {"DB_PASSWORD=ENC[AES256_GCM,data:x]\nLOG_LEVEL_unencrypted=debug\nsops_mac=ENC[AES256_GCM,data:y]\nsops_version=3.10.2\n", []string{"DB_PASSWORD"}},
		"db.json": {`{"ConnectionStrings": {"Default": "ENC[AES256_GCM,data:x]"}, "Port": "ENC[AES256_GCM,data:z]", "sops": {"mac": "ENC[AES256_GCM,data:y]", "version": "3.10.2"}}`, []string{"ConnectionStrings__Default", "Port"}},
		"db.yaml": {"hosts:\n  - ENC[AES256_GCM,data:x]\nsops:\n  mac: ENC[AES256_GCM,data:y]\n", []string{"hosts__0"}},
		"cert.pem": {`{"data": "ENC[AES256_GCM,data:x]", "sops": {}}`, nil},
	}
	for path, c := range cases {
		if got := encryptedNames(path, []byte(c.cipher)); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", path, got, c.want)
		}
	}
}
