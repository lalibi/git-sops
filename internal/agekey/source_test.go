package agekey

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAsksPerDecryptionForPluginsAndKeyCommands(t *testing.T) {
	const (
		secret = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n"
		plugin = "AGE-PLUGIN-YUBIKEY-1QQQQQQQQQQQQQQQQQQQQQQQ\n"
	)
	for _, c := range []struct {
		name, file, key, cmd string
		want                 bool
	}{
		{name: "no identity"},
		{name: "plaintext key", file: secret},
		{name: "plugin stub", file: "# yubikey\n" + plugin, want: true},
		{name: "plugin stub beside a key", file: secret + plugin, want: true},
		{name: "plugin in SOPS_AGE_KEY", file: secret, key: plugin, want: true},
		{name: "key in SOPS_AGE_KEY", file: secret, key: secret},
		{name: "SOPS_AGE_KEY_CMD", file: secret, cmd: "pass show age", want: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			keys := filepath.Join(t.TempDir(), "keys.txt")
			if c.file != "" {
				if err := os.WriteFile(keys, []byte(c.file), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("SOPS_AGE_KEY_FILE", keys)
			t.Setenv("SOPS_AGE_KEY", c.key)
			t.Setenv("SOPS_AGE_KEY_CMD", c.cmd)
			if got := AsksPerDecryption(); got != c.want {
				t.Fatalf("AsksPerDecryption() = %v, want %v", got, c.want)
			}
		})
	}
}
