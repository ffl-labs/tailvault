// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package deploy_test

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"testing"
)

// SUPPLY-6: the compose Tailscale sidecar (containerboot/tailscaled) must not
// lag the tailscale.com client library that WhoIs and LocalAPI calls come from.
// maxSidecarMinorSkew is the largest tolerated difference in minor versions
// (both are 1.x); a bump of go.mod should come with a bump of the sidecar tag
// and digest (deploy/RUNBOOK.md, "Updating pins").
const maxSidecarMinorSkew = 1

var (
	sidecarImageRe = regexp.MustCompile(`image:\s*tailscale/tailscale:v(\d+)\.(\d+)\.(\d+)@sha256:[0-9a-f]{64}\b`)
	tsModuleRe     = regexp.MustCompile(`(?m)^\s*tailscale\.com\s+v(\d+)\.(\d+)\.(\d+)\b`)
)

func semverOf(t *testing.T, m []string) (major, minor int) {
	t.Helper()
	var err error
	if major, err = strconv.Atoi(m[1]); err != nil {
		t.Fatal(err)
	}
	if minor, err = strconv.Atoi(m[2]); err != nil {
		t.Fatal(err)
	}
	return major, minor
}

// checkSidecarSkew is split out so the mutation cases below can exercise it.
func checkSidecarSkew(t *testing.T, compose, gomod string) error {
	t.Helper()
	im := sidecarImageRe.FindStringSubmatch(compose)
	if im == nil {
		return fmt.Errorf("compose has no tailscale/tailscale:vX.Y.Z@sha256:<digest> image")
	}
	gm := tsModuleRe.FindStringSubmatch(gomod)
	if gm == nil {
		return fmt.Errorf("go.mod has no tailscale.com requirement")
	}
	imMaj, imMin := semverOf(t, im)
	gmMaj, gmMin := semverOf(t, gm)
	if imMaj != gmMaj {
		return fmt.Errorf("sidecar major %d != module major %d", imMaj, gmMaj)
	}
	d := gmMin - imMin
	if d < 0 {
		d = -d
	}
	if d > maxSidecarMinorSkew {
		return fmt.Errorf("sidecar v%s.%s.%s vs tailscale.com v%s.%s.%s: %d minors apart (max %d); bump both together",
			im[1], im[2], im[3], gm[1], gm[2], gm[3], d, maxSidecarMinorSkew)
	}
	return nil
}

func TestTailscaleSidecarMatchesModule(t *testing.T) {
	compose, err := os.ReadFile("compose/compose.sidecar.yaml")
	if err != nil {
		t.Fatal(err)
	}
	gomod, err := os.ReadFile("../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkSidecarSkew(t, string(compose), string(gomod)); err != nil {
		t.Error(err)
	}
}

func TestSidecarSkewCheckDetectsDrift(t *testing.T) {
	const digest = "@sha256:0000000000000000000000000000000000000000000000000000000000000000"
	mod := "require (\n\ttailscale.com v1.106.3\n)\n"
	cases := []struct {
		image   string
		wantErr bool
	}{
		{"image: tailscale/tailscale:v1.106.3" + digest, false},
		{"image: tailscale/tailscale:v1.105.9" + digest, false},
		{"image: tailscale/tailscale:v1.98.10" + digest, true},
		{"image: tailscale/tailscale:v1.106.3", true}, // no digest: not a valid pin
	}
	for _, c := range cases {
		if err := checkSidecarSkew(t, c.image, mod); (err != nil) != c.wantErr {
			t.Errorf("%q: err=%v, wantErr=%v", c.image, err, c.wantErr)
		}
	}
}
