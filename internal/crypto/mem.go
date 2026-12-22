// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package crypto

// Zero overwrites b with zeros. The compiler may not elide this because the
// slice is written through a non-inlined loop over its backing array.
//
//go:noinline
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
