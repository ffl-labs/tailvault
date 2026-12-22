// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/policy"
)

// A full-document PUT that REMOVES a set entry must name the set on the row.
// The removed entry exists only on the active (old) side, so the diff has to
// start from the policy as written (Engine.Source), not the expanded form:
// with Current() the entry would look like the profile's own and "via" is lost.
func TestFullDocPutRemovingSetEntryNamesTheSet(t *testing.T) {
	e := newAccessEnv(t)
	if rec := e.putPolicy(strings.NewReader(setsAccessPolicy)); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	edited := strings.Replace(setsAccessPolicy, `operator_paths: ["shared/prod/dns/*"]`, `operator_paths: []`, 1)
	if edited == setsAccessPolicy {
		t.Fatal("test document not edited")
	}
	check := func(what string, changes []policy.Change) {
		t.Helper()
		var found bool
		for _, c := range changes {
			if c.Profile == "builder" && c.Direction == policy.Narrowed && c.Via == "set:dns-ops" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no narrowing row via set:dns-ops: %+v", what, changes)
		}
	}
	dry := e.do("PUT", "/v1/policy?dry_run=true", strings.NewReader(edited), asOp("op-fresh"), e.cond())
	if dry.Code != 200 {
		t.Fatalf("dry run: %d %s", dry.Code, dry.Body)
	}
	check("PUT dry_run", decode[api.PolicyApplyResult](t, dry).Changes)
	d := e.do("POST", "/v1/policy/diff", strings.NewReader(edited), asOp("op-stale"), withHeader("Content-Type", "application/yaml"))
	check("POST diff", decode[api.PolicyApplyResult](t, d).Changes)
	rec := e.putPolicy(strings.NewReader(edited))
	if rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	check("PUT apply", decode[api.PolicyApplyResult](t, rec).Changes)
}

// Access rows say which set grants them; entries the profile lists itself carry none.
func TestAccessRowsNameTheSet(t *testing.T) {
	e := newAccessEnv(t)
	if rec := e.putPolicy(strings.NewReader(setsAccessPolicy)); rec.Code != 200 {
		t.Fatalf("apply: %d %s", rec.Code, rec.Body)
	}
	av := decode[api.AccessAgentView](t, e.opGet("/v1/access/agent/"+e.a.id))
	if len(av.Tiers.Ask) != 1 || av.Tiers.Ask[0].ViaSet != "set:dns-ops" {
		t.Errorf("ask rows: %+v", av.Tiers.Ask)
	}
	if len(av.Tiers.Immediate) != 1 || av.Tiers.Immediate[0].ViaSet != "set:dns-ops" {
		t.Errorf("immediate rows: %+v", av.Tiers.Immediate)
	}
	// The secret view reports the same provenance per profile.
	sv := decode[api.AccessSecretView](t, e.opGet("/v1/access/secret?path=shared/prod/dns/OTHER"))
	var saw bool
	for _, p := range sv.Profiles {
		for _, r := range p.Rows {
			saw = saw || (r.ViaSet == "set:dns-ops")
		}
	}
	if !saw {
		t.Errorf("secret view has no row via set:dns-ops: %+v", sv.Profiles)
	}
}
