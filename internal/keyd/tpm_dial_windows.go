// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build windows

package keyd

import (
	"errors"

	"github.com/google/go-tpm/tpm2/transport"
)

// openTPMDevice: keyd is a Linux service; the Windows build exists only so the
// agent CLI (which shares the binary) can be cross-compiled.
func openTPMDevice(string) (transport.TPMCloser, error) {
	return nil, errors.New("keyd: TPM sealing is not supported on windows")
}
