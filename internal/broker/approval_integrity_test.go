// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

func TestPeekBodyHashesWholeBody(t *testing.T) {
	big := strings.Repeat("a", previewMax*3) + "TAIL"
	r := httptest.NewRequest("POST", "/", strings.NewReader(big))
	body, pv, sum, n, err := peekBody(r)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte(big))
	if sum != hex.EncodeToString(want[:]) || n != len(big) {
		t.Fatalf("hash/len = %s/%d", sum, n)
	}
	if !strings.HasSuffix(pv, "…") || strings.Contains(pv, "TAIL") {
		t.Fatalf("preview should be truncated: %q", pv)
	}
	got, _ := io.ReadAll(body)
	if string(got) != big {
		t.Fatal("forwarded body differs from the original")
	}
	// bodies that differ only after the preview window must hash differently
	r2 := httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("a", previewMax*3)+"TAIM"))
	_, pv2, sum2, _, _ := peekBody(r2)
	if pv2 != pv || sum2 == sum {
		t.Fatal("tail change must change the hash but not the preview")
	}
}

func TestMethodOverride(t *testing.T) {
	svc := contract.ServiceSpec{}
	for _, tc := range []struct {
		hdr, query string
		deny       []string
		want       bool
	}{
		{hdr: "X-HTTP-Method-Override", want: true},
		{hdr: "x_method_override", want: true},
		{hdr: "X-Http-Method", want: true},
		{hdr: "X-Request-Id", want: false},
		{query: "_method=DELETE", want: true},
		{query: "a=1&%5FMETHOD=PUT", want: true},
		{query: ".method=DELETE", want: true},
		{query: "%20_method=DELETE", want: true},
		{query: "+_method=DELETE", want: true},
		{query: "[method=DELETE", want: true},
		{query: "_method[x]=DELETE", want: true},
		{query: "a=1;_method=DELETE", want: true},
		{query: "_method%00=DELETE", want: true},
		{query: "_method%00x=DELETE", want: true},
		{query: "_method%00%zz=DELETE", want: true},
		{query: "_metho%64%00%=DELETE", want: true},
		{query: "page=2", want: false},
		{query: "_method=DELETE", deny: []string{"verb"}, want: false}, // configured list replaces the default
		{query: "Verb=DELETE", deny: []string{"verb"}, want: true},
	} {
		r := httptest.NewRequest("GET", "/x?"+tc.query, nil)
		if tc.hdr != "" {
			r.Header[tc.hdr] = []string{"DELETE"}
		}
		s := svc
		s.DenyQuery = tc.deny
		if got := methodOverride(r, s) != ""; got != tc.want {
			t.Errorf("%+v: got %v", tc, got)
		}
	}
	_ = http.MethodGet
}
