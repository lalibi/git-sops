//go:build !windows

package keyagent

import "os"

func mkdirPrivate(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

func restrictSocket(path string) error { return os.Chmod(path, 0o600) }
