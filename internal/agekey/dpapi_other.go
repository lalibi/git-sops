//go:build !windows

package agekey

import "errors"

// DPAPISupported reports whether KindDPAPI can be used on this platform.
const DPAPISupported = false

var errNoDPAPI = errors.New("DPAPI protection is only available on Windows; use a passphrase")

func dpapiProtect([]byte) ([]byte, error)   { return nil, errNoDPAPI }
func dpapiUnprotect([]byte) ([]byte, error) { return nil, errNoDPAPI }
