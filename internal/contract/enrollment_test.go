// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package contract_test

import (
	"crypto/ed25519"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Shared test vector for the CLI and the server: both sides MUST build these exact bytes.
func fixedRequest() contract.EnrollmentRequest {
	return contract.EnrollmentRequest{
		Name: "claude-devbox", Host: "devbox", Reason: "Build and review PRs",
		Access:    contract.EnrollmentAccess{Kind: "template", Name: "hermes-like", Params: &contract.EnrollmentParams{Services: []string{"github"}}},
		PublicKey: []byte("0123456789abcdef0123456789abcdef"),
		Join:      &contract.EnrollJoin{Recipient: "age1example"},
		TS:        1796841764,
		Signature: []byte("must-not-be-part-of-the-signed-bytes"),
	}
}

func TestEnrollCanonicalBodyVector(t *testing.T) {
	const want = `{"name":"claude-devbox","host":"devbox","reason":"Build and review PRs",` +
		`"access":{"kind":"template","name":"hermes-like","params":{"services":["github"]}},` +
		`"public_key":"MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=","join":{"recipient":"age1example"},"ts":1796841764}`
	if got := string(fixedRequest().CanonicalBody()); got != want {
		t.Fatalf("canonical body changed (the CLI signs these bytes):\n got %s\nwant %s", got, want)
	}
	r := fixedRequest()
	r.Signature = nil
	if string(r.CanonicalBody()) != want {
		t.Fatal("the signature is part of the signed bytes")
	}
	// A fixed signing string: authority and body hash, nothing else.
	s := string(contract.EnrollRequestSigningString("vault.example.ts.net:8443", fixedRequest()))
	if !strings.HasPrefix(s, "tailvault-enroll-v2\nvault.example.ts.net:8443\n") || len(s) != len("tailvault-enroll-v2\nvault.example.ts.net:8443\n")+64 {
		t.Fatalf("signing string: %q", s)
	}
	if other := string(contract.EnrollRequestSigningString("other.example.ts.net:8443", fixedRequest())); other == s {
		t.Fatal("the vault authority is not part of the signed string")
	}
}

func TestEnrollCanonicalBodyCoversEveryField(t *testing.T) {
	base := string(contract.EnrollRequestSigningString("v", fixedRequest()))
	muts := map[string]func(r *contract.EnrollmentRequest){
		"name":      func(r *contract.EnrollmentRequest) { r.Name += "x" },
		"host":      func(r *contract.EnrollmentRequest) { r.Host += "x" },
		"reason":    func(r *contract.EnrollmentRequest) { r.Reason += "x" },
		"kind":      func(r *contract.EnrollmentRequest) { r.Access.Kind = "same_as" },
		"access":    func(r *contract.EnrollmentRequest) { r.Access.Name += "x" },
		"services":  func(r *contract.EnrollmentRequest) { r.Access.Params.Services = append(r.Access.Params.Services, "x") },
		"namespace": func(r *contract.EnrollmentRequest) { r.Access.Params.Namespace = "x" },
		"leases":    func(r *contract.EnrollmentRequest) { r.Access.Params.Leases = []string{"x"} },
		"key": func(r *contract.EnrollmentRequest) {
			r.PublicKey = append([]byte(nil), r.PublicKey...)
			r.PublicKey[0]++
		},
		"join":    func(r *contract.EnrollmentRequest) { r.Join.Recipient += "x" },
		"no join": func(r *contract.EnrollmentRequest) { r.Join = nil },
		"ts":      func(r *contract.EnrollmentRequest) { r.TS++ },
	}
	for name, mut := range muts {
		r := fixedRequest()
		mut(&r)
		if string(contract.EnrollRequestSigningString("v", r)) == base {
			t.Errorf("changing %s does not change the signed bytes", name)
		}
	}
}

func TestEnrollProofSigningStringVector(t *testing.T) {
	got := string(contract.EnrollProofSigningString("vault.example.ts.net:8443", "enr_7K2M", "get", "/v1/enrollments/enr_7K2M", 1796841764))
	want := "tailvault-enroll-proof-v1\nvault.example.ts.net:8443\nenr_7K2M\nGET\n/v1/enrollments/enr_7K2M\n1796841764"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestSignatureHash(t *testing.T) {
	if a, b := contract.SignatureHash([]byte("a")), contract.SignatureHash([]byte("b")); a == b || len(a) != 64 {
		t.Fatalf("%s %s", a, b)
	}
}

// B2: anything that changes what approval does changes the digest. Every PlanBinding field must matter.
func TestPlanBindingDigestCoversEveryField(t *testing.T) {
	acc := &contract.EnrollmentAccess{Kind: "template", Name: "ci"}
	base := contract.PlanBinding{RequestID: "enr_1", RequesterNodeID: "n1", KeyFP: "SHA256:a", Access: *acc, Effective: *acc, TemplateVersion: "ci@1",
		Mode: "attach", ExcludeServices: []string{"a"}, AccessOverride: acc, Action: contract.ActionCreateProfile, ProfileName: "p", ProfileYAML: "y",
		PolicyVersion: 3, PolicySHA256: "abc", JoinRequired: false}
	d0 := base.Digest()
	if d0 != base.Digest() || len(d0) != 64 {
		t.Fatal("digest is not stable")
	}
	rt := reflect.TypeOf(base)
	for i := range rt.NumField() {
		f := rt.Field(i)
		m := base
		v := reflect.ValueOf(&m).Elem().Field(i)
		switch v.Kind() {
		case reflect.String:
			v.SetString(v.String() + "x")
		case reflect.Int, reflect.Int64:
			v.SetInt(v.Int() + 1)
		case reflect.Bool:
			v.SetBool(!v.Bool())
		case reflect.Slice:
			v.Set(reflect.Append(v, reflect.ValueOf("zzz")))
		case reflect.Pointer:
			v.Set(reflect.ValueOf(&contract.EnrollmentAccess{Kind: "profile", Name: "other"}))
		case reflect.Struct:
			v.Set(reflect.ValueOf(contract.EnrollmentAccess{Kind: "profile", Name: "other"}))
		default:
			t.Fatalf("unhandled field kind %s for %s", v.Kind(), f.Name)
		}
		if m.Digest() == d0 {
			t.Errorf("PlanBinding.%s is not covered by the digest", f.Name)
		}
	}
	// Nil override and empty exclusions hash equal to unset; exclusion order does not matter.
	a, b := base, base
	a.ExcludeServices, b.ExcludeServices = []string{"x", "y"}, []string{"y", "x"}
	if a.Digest() != b.Digest() {
		t.Fatal("exclude_services order changed the digest")
	}
	c, d := base, base
	c.ExcludeServices, d.ExcludeServices = nil, []string{}
	if c.Digest() != d.Digest() {
		t.Fatal("nil vs empty exclude_services changed the digest")
	}
	// The digest does not depend on JSON field order the client chooses; it is computed from the typed struct.
	raw, _ := json.Marshal(base)
	var round contract.PlanBinding
	if err := json.Unmarshal(raw, &round); err != nil || round.Digest() != d0 {
		t.Fatalf("round trip: %v", err)
	}
}

func TestMayEnroll(t *testing.T) {
	mk := func(g ...contract.CapAgentGrant) contract.Caller {
		var raws []json.RawMessage
		for _, x := range g {
			b, _ := json.Marshal(x)
			raws = append(raws, b)
		}
		return contract.Caller{Caps: map[string][]json.RawMessage{contract.CapAgentName(): raws}}
	}
	if mk(contract.CapAgentGrant{Enroll: true}).MayEnroll() != true {
		t.Fatal("enroll grant")
	}
	if mk(contract.CapAgentGrant{Profiles: []string{"p"}}).MayEnroll() {
		t.Fatal("a profiles grant must not imply enroll")
	}
	if !mk(contract.CapAgentGrant{Profiles: []string{"p"}}, contract.CapAgentGrant{Enroll: true}).MayEnroll() {
		t.Fatal("any element may carry it")
	}
	if (contract.Caller{}).MayEnroll() {
		t.Fatal("no caps")
	}
	// {"enroll": true} grants no profile (the legacy rule can never be satisfied by it).
	if got := mk(contract.CapAgentGrant{Enroll: true}).GrantedProfiles(); len(got) != 0 {
		t.Fatalf("profiles: %v", got)
	}
	bad := contract.Caller{Caps: map[string][]json.RawMessage{contract.CapAgentName(): {json.RawMessage(`{"enroll":"yes"}`)}}}
	if bad.MayEnroll() {
		t.Fatal("malformed grant must not enroll")
	}
}

func TestNewErrorCodes(t *testing.T) {
	for code, want := range map[contract.ErrorCode]struct{ status, exit int }{
		contract.CodeProfileUnknown:  {404, 32},
		contract.CodeJoinUnavailable: {503, 33},
	} {
		if !code.Valid() || code.HTTPStatus() != want.status || code.ExitCode() != want.exit || code.Retryable() {
			t.Errorf("%s: %d %d %v", code, code.HTTPStatus(), code.ExitCode(), code.Retryable())
		}
		if back, ok := contract.CodeForExit(want.exit); !ok || back != code {
			t.Errorf("exit %d maps to %s", want.exit, back)
		}
	}
	// The three reused codes keep their meaning and numbers (M7).
	for code, exit := range map[contract.ErrorCode]int{contract.CodeEnrollmentPending: 12, contract.CodeApprovalDenied: 20, contract.CodeNotEnrolled: 11} {
		if code.ExitCode() != exit {
			t.Errorf("%s exit %d", code, code.ExitCode())
		}
	}
}

func TestEnrollRequestRoundTripsThroughJSON(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	r := fixedRequest()
	r.PublicKey = pub
	r.Signature = ed25519.Sign(priv, contract.EnrollRequestSigningString("v", r))
	raw, _ := json.Marshal(r)
	var back contract.EnrollmentRequest
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&back); err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, contract.EnrollRequestSigningString("v", back), back.Signature) {
		t.Fatal("a request does not verify after a JSON round trip: the canonical form is not stable")
	}
}
