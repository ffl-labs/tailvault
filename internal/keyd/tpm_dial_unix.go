// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build !windows

package keyd

import (
	"os"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"
)

// openTPMDevice opens the TPM at dev. A Unix socket (swtpm --server
// type=unixio) is used for the vTPM live check; real hosts use the
// /dev/tpmrm0 character device.
func openTPMDevice(dev string) (transport.TPMCloser, error) {
	if fi, err := os.Stat(dev); err == nil && fi.Mode()&os.ModeSocket != 0 {
		return linuxudstpm.Open(dev)
	}
	return linuxtpm.Open(dev)
}
