// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestParseDeleteListAndSplit(t *testing.T) {
	got, err := ParseDeleteList([]byte("# old\n\nshared/a  extra col\nfolder/\n\tshared/b\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"shared/a", "folder/", "shared/b"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	req := splitDeleteTargets(append(got, "shared/a"))
	if !reflect.DeepEqual(req.Paths, []string{"shared/a", "shared/b"}) || !reflect.DeepEqual(req.Prefixes, []string{"folder/"}) {
		t.Fatalf("split: %+v", req)
	}
}

// The apply request names the planned ids only, so a secret added below a folder after the
// dry run cannot be deleted unseen.
func TestDeleteAppliesThePlannedIDs(t *testing.T) {
	var plan bulkDeleteResult
	if err := json.Unmarshal([]byte(`{"ok":true,"secrets":[{"id":"sec_1","path":"old/a"},{"id":"sec_2","path":"old/b"}]}`), &plan); err != nil {
		t.Fatal(err)
	}
	if got, want := plan.applyRequest(false, nil), (bulkDeleteRequest{IDs: []string{"sec_1", "sec_2"}}); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v want %+v", got, want)
	}
}

// The apply carries the plan's digest and the operator's choices, so the policy edit
// that is applied is the one that was printed.
func TestDeleteApplyCarriesDigestAndChoices(t *testing.T) {
	var plan bulkDeleteResult
	const js = `{"ok":true,"plan_digest":"abc","secrets":[{"id":"sec_1","path":"old/a"}],
		"empty_entries":[{"list":"use.operator_paths","entry":"old/*","profile":"p1","tier":"immediate","paths":["old/a"]},
		                 {"list":"use.operator_paths","entry":"old/*","profile":"p2","tier":"immediate","paths":["old/a"]}]}`
	if err := json.Unmarshal([]byte(js), &plan); err != nil {
		t.Fatal(err)
	}
	clear, err := plan.clearRefs([]string{"old/*"})
	if err != nil || len(clear) != 2 {
		t.Fatalf("clearRefs: %v %+v", err, clear)
	}
	req := plan.applyRequest(true, clear)
	if req.PlanDigest != "abc" || !req.KeepCreate || len(req.ClearEmpty) != 2 || !reflect.DeepEqual(req.IDs, []string{"sec_1"}) {
		t.Fatalf("apply request: %+v", req)
	}
	// Only an entry the plan offers can be ticked.
	if _, err := plan.clearRefs([]string{"never/offered/*"}); err == nil {
		t.Fatal("a tick for an entry that is not offered was accepted")
	}
}

func TestCleanupSelection(t *testing.T) {
	var plan cleanupResult
	const js = `{"entries":[
		{"list":"use.operator_paths","entry":"a/seen","profile":"p","selected":true},
		{"list":"use.operator_paths","entry":"b/never","profile":"p"},
		{"list":"create.paths","entry":"c/staged","profile":"p"}]}`
	if err := json.Unmarshal([]byte(js), &plan); err != nil {
		t.Fatal(err)
	}
	names := func(rs []policyEntryRef) []string {
		out := []string{}
		for _, r := range rs {
			out = append(out, r.Entry)
		}
		return out
	}
	sel := func(in, ex []string) []string {
		rs, err := plan.selection(in, ex)
		if err != nil {
			t.Fatal(err)
		}
		return names(rs)
	}
	if got := sel(nil, nil); !reflect.DeepEqual(got, []string{"a/seen"}) {
		t.Fatalf("default: %v", got)
	}
	if got := sel([]string{"b/never"}, []string{"a/seen"}); !reflect.DeepEqual(got, []string{"b/never"}) {
		t.Fatalf("include/exclude: %v", got)
	}
	// A typo is refused, in either flag, instead of being ignored.
	for _, c := range [][2][]string{{{"b/nevr"}, nil}, {nil, {"a/sen"}}} {
		if _, err := plan.selection(c[0], c[1]); err == nil || !strings.Contains(err.Error(), "does not offer") {
			t.Fatalf("unknown entry %v: %v", c, err)
		}
	}
}
