// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"encoding/json"
	"reflect"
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
	if got, want := plan.applyRequest(), (bulkDeleteRequest{IDs: []string{"sec_1", "sec_2"}}); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v want %+v", got, want)
	}
}
