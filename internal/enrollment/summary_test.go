// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package enrollment_test

import (
	"encoding"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/enrollment"
)

var textMarshaler = reflect.TypeFor[encoding.TextMarshaler]()

// isLeaf: scalar kinds and text-marshalled types (Duration, Rate) are leaves.
func isLeaf(t reflect.Type) bool {
	if t.Implements(textMarshaler) || reflect.PointerTo(t).Implements(textMarshaler) {
		return true
	}
	switch t.Kind() {
	case reflect.Struct, reflect.Slice, reflect.Map, reflect.Pointer:
		return false
	}
	return true
}

// exempt fields are not capabilities: derived names and request-time inputs that never appear in a policy document.
var exempt = map[string]string{
	"ProfileSpec.Name":    "derived from the map key",
	"Rule.ID":             "assigned by the compiler",
	"LeaseSpec.Name":      "derived from the map key",
	"LeaseSpec.PublicKey": "request-time only; never in policy YAML",
	"LeaseSpec.Reason":    "request-time only; never in policy YAML",
}

// leafPaths enumerates every settable leaf under t as a list of field-name steps.
func leafPaths(t reflect.Type, prefix []string, seen map[reflect.Type]bool, out *[][]string) {
	switch {
	case isLeaf(t):
		*out = append(*out, slices.Clone(prefix))
	case t.Kind() == reflect.Slice, t.Kind() == reflect.Pointer:
		leafPaths(t.Elem(), prefix, seen, out)
	case t.Kind() == reflect.Map:
		leafPaths(t.Elem(), prefix, seen, out)
	case t.Kind() == reflect.Struct:
		if seen[t] {
			return
		}
		seen[t] = true
		defer delete(seen, t)
		for i := range t.NumField() {
			f := t.Field(i)
			if !f.IsExported() || exempt[t.Name()+"."+f.Name] != "" {
				continue
			}
			leafPaths(f.Type, append(slices.Clone(prefix), f.Name), seen, out)
		}
	}
}

// build returns a value of type t with only the leaf at path set to something non-zero.
func build(t reflect.Type, path []string) reflect.Value {
	switch {
	case len(path) == 0 && isLeaf(t):
		return nonZeroLeaf(t)
	case t.Kind() == reflect.Slice:
		s := reflect.MakeSlice(t, 1, 1)
		s.Index(0).Set(build(t.Elem(), path))
		return s
	case t.Kind() == reflect.Map:
		m := reflect.MakeMap(t)
		m.SetMapIndex(reflect.ValueOf("x"), build(t.Elem(), path))
		return m
	case t.Kind() == reflect.Pointer:
		p := reflect.New(t.Elem())
		p.Elem().Set(build(t.Elem(), path))
		return p
	case t.Kind() == reflect.Struct:
		v := reflect.New(t).Elem()
		if len(path) > 0 {
			v.FieldByName(path[0]).Set(build(v.FieldByName(path[0]).Type(), path[1:]))
		}
		return v
	}
	panic("unhandled type " + t.String())
}

func nonZeroLeaf(t reflect.Type) reflect.Value {
	v := reflect.New(t).Elem()
	switch {
	case t == reflect.TypeFor[contract.Rate]():
		v.Set(reflect.ValueOf(contract.Rate{N: 7, Per: time.Hour}))
	case t == reflect.TypeFor[contract.Duration]():
		v.SetInt(int64(90 * time.Minute))
	case t.Kind() == reflect.String:
		v.SetString("x")
	case t.Kind() == reflect.Bool:
		v.SetBool(true)
	case t.Kind() >= reflect.Int && t.Kind() <= reflect.Int64:
		v.SetInt(3)
	default:
		panic("unhandled leaf " + t.String())
	}
	return v
}

// M6: a capability can never be granted by an approval screen that does not show it. Every settable
// leaf of ProfileSpec, set alone, must change Summarize or Widens. Adding a field without teaching
// both of them turns this test red.
func TestSummarizeCoversProfileSpec(t *testing.T) {
	rt := reflect.TypeFor[contract.ProfileSpec]()
	var paths [][]string
	leafPaths(rt, nil, map[reflect.Type]bool{}, &paths)
	if len(paths) < 25 {
		t.Fatalf("enumerated only %d leaves; the walker is broken", len(paths))
	}
	zeroSum, zeroWide := enrollment.Summarize(contract.ProfileSpec{}), enrollment.Widens(contract.ProfileSpec{})
	for _, p := range paths {
		spec := build(rt, p).Interface().(contract.ProfileSpec)
		sum, wide := enrollment.Summarize(spec), enrollment.Widens(spec)
		if slices.Equal(sum, zeroSum) && slices.Equal(wide, zeroWide) {
			t.Errorf("ProfileSpec.%s has neither a Summarize rendering nor a widening flag: an approval could grant it invisibly", strings.Join(p, "."))
		}
	}
}

// The walker itself must see through maps, slices and nested structs, or the test above proves nothing.
func TestCoverageWalkerFindsNestedFields(t *testing.T) {
	var paths [][]string
	leafPaths(reflect.TypeFor[contract.ProfileSpec](), nil, map[reflect.Type]bool{}, &paths)
	have := map[string]bool{}
	for _, p := range paths {
		have[strings.Join(p, ".")] = true
	}
	for _, want := range []string{
		"AllowReveal", "KeyTTL", "Tailnet.Tags", "Enrollment", "Services.Allow.Methods", "Services.Approve.Paths", "Services.Rate",
		"Leases.Mode", "Leases.MaxTTL", "Secrets.Create.Paths", "Secrets.Rotate.Activate", "Secrets.Use.ApproveOperatorPaths", "Secrets.MaxSecrets",
	} {
		if !have[want] {
			t.Errorf("walker missed %s (have %d leaves)", want, len(have))
		}
	}
}

func TestWidensFlags(t *testing.T) {
	rule := func(m string, p ...string) []contract.Rule { return []contract.Rule{{Methods: []string{m}, Paths: p}} }
	cases := []struct {
		name string
		spec contract.ProfileSpec
		want []string
		not  []string
	}{
		{"empty", contract.ProfileSpec{}, nil, []string{enrollment.FlagServiceAccess, enrollment.FlagSecretWrite}},
		{"read only", contract.ProfileSpec{Services: map[string]contract.ServiceRules{"a": {Allow: rule("GET", "/x")}}},
			[]string{enrollment.FlagServiceAccess, enrollment.FlagNoApproval}, []string{enrollment.FlagWriteMethods, enrollment.FlagDeleteMethod, enrollment.FlagWildcardPath}},
		{"write", contract.ProfileSpec{Services: map[string]contract.ServiceRules{"a": {Allow: rule("POST", "/x")}}}, []string{enrollment.FlagWriteMethods}, nil},
		{"delete behind approval is still shown", contract.ProfileSpec{Services: map[string]contract.ServiceRules{"a": {Approve: rule("DELETE", "/x")}}},
			[]string{enrollment.FlagDeleteMethod, enrollment.FlagWriteMethods}, []string{enrollment.FlagNoApproval}},
		{"wildcard", contract.ProfileSpec{Services: map[string]contract.ServiceRules{"a": {Allow: rule("GET", "/**")}}}, []string{enrollment.FlagWildcardPath}, nil},
		{"secrets", contract.ProfileSpec{Secrets: contract.SecretRules{Use: contract.SecretUse{Paths: []string{"a/**"}}}}, []string{enrollment.FlagSecretWrite}, nil},
		{"leases", contract.ProfileSpec{Leases: map[string]contract.LeaseSpec{"l": {Mode: contract.LeaseSSHCert}}}, []string{"lease_ssh_cert"}, nil},
		{"reveal and auto", contract.ProfileSpec{AllowReveal: true, Enrollment: contract.EnrollAuto}, []string{enrollment.FlagAllowReveal, enrollment.FlagEnrollmentAuto}, nil},
	}
	for _, tc := range cases {
		got := enrollment.Widens(tc.spec)
		for _, w := range tc.want {
			if !slices.Contains(got, w) {
				t.Errorf("%s: missing %s in %v", tc.name, w, got)
			}
		}
		for _, n := range tc.not {
			if slices.Contains(got, n) {
				t.Errorf("%s: unexpected %s in %v", tc.name, n, got)
			}
		}
	}
	many := contract.ProfileSpec{Services: map[string]contract.ServiceRules{}}
	for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
		many.Services[n] = contract.ServiceRules{}
	}
	if !slices.Contains(enrollment.Widens(many), enrollment.FlagManyServices) {
		t.Errorf("more than five services must be flagged")
	}
}

func TestSummarizeIsStableAndReadable(t *testing.T) {
	st := (&fixture{t: t}).seededPolicy()
	got := enrollment.Summarize(st.Profiles["hermes"])
	text := strings.Join(got, "\n")
	for _, want := range []string{"Nodes tagged tag:hermes only", "github: allowed: GET /repos/acme/**; needs approval: DELETE /repos/acme/**; rate 600/h", "Lease pg-analytics: dynamic", "Create secrets under agents/hermes/** (approve)"} {
		if !strings.Contains(text, want) {
			t.Errorf("summary lacks %q:\n%s", want, text)
		}
	}
	if again := enrollment.Summarize(st.Profiles["hermes"]); !slices.Equal(got, again) {
		t.Fatal("Summarize is not deterministic (map order leaked)")
	}
}
