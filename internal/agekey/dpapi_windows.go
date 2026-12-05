package agekey

import (
	"bytes"
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DPAPISupported reports whether KindDPAPI can be used on this platform.
const DPAPISupported = true

// The entropy is not a secret; it only keeps generic DPAPI tools from unwrapping the blob by accident.
var dpapiEntropy = []byte("git-sops age identity v1")

func blobOf(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func takeBlob(out *windows.DataBlob) []byte {
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	data := unsafe.Slice(out.Data, out.Size)
	result := bytes.Clone(data)
	clear(data)
	return result
}

func dpapiProtect(plain []byte) ([]byte, error) {
	desc, err := windows.UTF16PtrFromString("git-sops age identity")
	if err != nil {
		return nil, err
	}
	var out windows.DataBlob
	if err := windows.CryptProtectData(blobOf(plain), desc, blobOf(dpapiEntropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	return takeBlob(&out), nil
}

func dpapiUnprotect(blob []byte) ([]byte, error) {
	if len(blob) == 0 {
		return nil, errors.New("empty DPAPI blob")
	}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(blobOf(blob), nil, blobOf(dpapiEntropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return nil, err
	}
	return takeBlob(&out), nil
}
