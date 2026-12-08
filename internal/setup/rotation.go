package setup

import (
	"fmt"
	"slices"
	"strings"

	"github.com/lalibi/git-sops/internal/gitx"
	"github.com/lalibi/git-sops/internal/sopsx"
	"github.com/lalibi/git-sops/internal/ui"
)

// Exposure is one protected file a recipient could decrypt, with the names of its encrypted
// values. Names is empty for a file SOPS encrypts whole, such as a certificate.
type Exposure struct {
	Path  string
	Names []string
}

// exposedTo lists the protected files whose ciphertext at rev names any of recipients. It reads
// only public metadata and the names SOPS leaves readable, so it needs no private key. A file
// whose metadata cannot be read is listed too: losing a value to rotate is worse than one more.
func exposedTo(g *gitx.Git, rev string, paths, recipients []string) ([]Exposure, error) {
	var out []Exposure
	blobs := g.Blobs()
	defer blobs.Close()
	for _, path := range paths {
		blob, err := blobs.Read(rev + ":" + path)
		if err != nil {
			continue // not in rev, so nobody received it from there
		}
		if keys, err := sopsx.CipherRecipients(path, blob); err == nil && !slices.ContainsFunc(recipients, func(r string) bool { return slices.Contains(keys, r) }) {
			continue
		}
		out = append(out, Exposure{Path: path, Names: encryptedNames(path, blob)})
	}
	return out, nil
}

// encryptedNames returns the names of the values SOPS encrypted in a structured file, in file
// order, leaving out its own metadata and values kept in plaintext by an unencrypted rule.
func encryptedNames(path string, cipher []byte) []string {
	pairs, err := SecretEnv(path, cipher)
	if err != nil {
		return nil
	}
	metadata := "sops" + EnvSeparator
	if sopsx.TypesFor(path).Plain == "dotenv" {
		metadata = "sops_"
	}
	var names []string
	for _, p := range pairs {
		if p[0] == "sops" || strings.HasPrefix(p[0], metadata) || !strings.HasPrefix(p[1], "ENC[") {
			continue
		}
		names = append(names, p[0])
	}
	return names
}

// printRotationChecklist tells a maintainer which values a removed recipient could read, because
// re-encrypting does not take back what they already decrypted.
func printRotationChecklist(exposed []Exposure) {
	if len(exposed) == 0 {
		return
	}
	const shown = 8
	ui.Section("Rotate the credentials the removed recipient could read")
	for _, x := range exposed {
		value := "the whole file"
		if len(x.Names) > 0 {
			value = strings.Join(x.Names[:min(len(x.Names), shown)], ", ")
			if len(x.Names) > shown {
				value += fmt.Sprintf(" and %d more", len(x.Names)-shown)
			}
		}
		ui.Row(ui.StatusWarn, x.Path, value)
	}
	ui.Printf("")
	ui.Printf("Old commits still hold ciphertext the removed recipient can decrypt, and they may have kept copies.")
	ui.Printf("Change each value at its source (database, API, certificate authority), then update the file.")
}
