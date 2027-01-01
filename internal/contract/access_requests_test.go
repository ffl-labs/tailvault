// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAccessRequestKey(t *testing.T) {
	_, k := CanonicalAccessPaths([]AccessRequestPath{{Path: "team/a/X"}})
	if AccessRequestKey(k, "") != k {
		t.Fatal("a request without a write folder must keep its key")
	}
	a, b := AccessRequestKey(k, "team/builds"), AccessRequestKey(k, "team/other")
	if a == k || a == b || a != AccessRequestKey(k, "team/builds") {
		t.Fatalf("keys: %s %s %s", k, a, b)
	}
}

// Stored records decode leniently: one written before the write folder existed has no such
// field, and one written by a newer build may carry fields this one does not know.
func TestAccessRequestRecordDecodesLeniently(t *testing.T) {
	var old AccessRequestRecord
	if err := json.Unmarshal([]byte(`{"id":"acr_1","status":"pending","agent_id":"agt_1","paths":[{"path":"a/b"}],"reason":"r"}`), &old); err != nil || old.WriteFolder != "" || old.WriteGranted {
		t.Fatalf("old record: %+v %v", old, err)
	}
	var newer AccessRequestRecord
	if err := json.Unmarshal([]byte(`{"id":"acr_2","write_folder":"team/builds","write_granted":true,"field_from_the_future":1}`), &newer); err != nil || newer.WriteFolder != "team/builds" || !newer.WriteGranted {
		t.Fatalf("newer record: %+v %v", newer, err)
	}
	// the agent's own request is not lenient: the server decodes it strictly
	dec := json.NewDecoder(strings.NewReader(`{"paths":[],"reason":"x","tier":"immediate"}`))
	dec.DisallowUnknownFields()
	var c AccessRequestCreate
	if err := dec.Decode(&c); err == nil {
		t.Fatal("a tier in a request body must be refused")
	}
}
