package filter

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
)

// A command that has just decrypted files into the working tree knows which staged ciphertext
// each plaintext came from. The git add that then refreshes their index entries would run the
// clean filter, which starts Git and SOPS again for every file to find that out. Known hands
// the answer to the clean filter instead.
//
// The hints travel in a temporary file named by KnownEnv. Each one holds the staged blob and an
// HMAC of the plaintext under a one-time key that only that git add's environment carries, so
// the file alone tells nothing about the plaintext. A hint applies only to input with exactly
// that content, so the clean filter returns the blob it would have chosen itself.
const (
	KnownEnv = "GIT_SOPS_KNOWN"
	// KnownKeyEnv holds the hex HMAC key of the hints in KnownEnv.
	KnownKeyEnv = "GIT_SOPS_KNOWN_KEY"
)

// Known maps paths to the staged ciphertext of plaintext known to decrypt from it.
type Known struct {
	key   []byte
	hints map[string]knownHint
}

type knownHint struct {
	MAC  []byte `json:"mac"`
	Blob []byte `json:"blob"`
}

// NewKnown starts an empty set of hints under a fresh key.
func NewKnown() *Known {
	key := make([]byte, 32)
	rand.Read(key) // never fails
	return &Known{key: key, hints: map[string]knownHint{}}
}

// Add records that plain is the decryption of blob, the staged version of path.
func (k *Known) Add(path string, plain, blob []byte) {
	k.hints[path] = knownHint{MAC: k.mac(path, plain), Blob: blob}
}

func (k *Known) mac(path string, plain []byte) []byte {
	m := hmac.New(sha256.New, k.key)
	m.Write([]byte(path))
	m.Write([]byte{0})
	m.Write(plain)
	return m.Sum(nil)
}

// Write saves the hints to a temporary file. It returns the environment variables that pass them
// to the clean filter of a Git command, and a function that removes the file.
func (k *Known) Write() (env []string, remove func(), err error) {
	f, err := os.CreateTemp("", "git-sops-known-*")
	if err != nil {
		return nil, nil, err
	}
	remove = func() { os.Remove(f.Name()) }
	if err := errors.Join(json.NewEncoder(f).Encode(k.hints), f.Close()); err != nil {
		remove()
		return nil, nil, err
	}
	return []string{KnownEnv + "=" + f.Name(), KnownKeyEnv + "=" + hex.EncodeToString(k.key)}, remove, nil
}

// LoadKnown reads the hints that this process's environment names. Without them, or when they
// cannot be read, it returns an empty set and the clean filter works everything out itself.
func LoadKnown() *Known {
	file, keyHex := os.Getenv(KnownEnv), os.Getenv(KnownKeyEnv)
	if file == "" || keyHex == "" {
		return &Known{}
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != 32 {
		return &Known{}
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return &Known{}
	}
	var hints map[string]knownHint
	if json.Unmarshal(data, &hints) != nil {
		return &Known{}
	}
	return &Known{key: key, hints: hints}
}

// Lookup returns the staged blob of path when a hint vouches that input is its plaintext.
func (k *Known) Lookup(path string, input []byte) ([]byte, bool) {
	h, ok := k.hints[path]
	if !ok || !hmac.Equal(h.MAC, k.mac(path, input)) {
		return nil, false
	}
	return h.Blob, true
}
