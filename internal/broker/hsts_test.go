// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"net/http"
	"testing"
)

// F-04: an upstream's HSTS policy is about the upstream's host. Relayed, it
// would set policy (includeSubDomains, preload) for the vault's own name.
func TestUpstreamHSTSIsNotRelayed(t *testing.T) {
	e := newEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=1; includeSubDomains; preload")
	})
	resp, _ := e.do(t, "GET", "/b/api/x", nil, "")
	if v := resp.Header.Values("Strict-Transport-Security"); len(v) != 0 {
		t.Fatalf("upstream HSTS relayed: %q", v)
	}
}
