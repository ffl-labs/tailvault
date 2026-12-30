// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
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
