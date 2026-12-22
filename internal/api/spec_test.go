// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"encoding/json"
	"fmt"
	"mime"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"

	apispec "github.com/ffl-labs/tailvault/api"
	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

const specURL = "https://tailvault.test/openapi.json"

// spec is api/openapi.yaml loaded once as decoded JSON.
type spec struct {
	doc      map[string]any
	compiler *jsonschema.Compiler
	mu       sync.Mutex
	cache    map[string]*jsonschema.Schema
}

var (
	specOnce sync.Once
	theSpec  *spec
	specErr  error
)

func loadSpec(t testing.TB) *spec {
	t.Helper()
	specOnce.Do(func() {
		var y any
		if err := yaml.Unmarshal(apispec.YAML, &y); err != nil {
			specErr = err
			return
		}
		b, err := json.Marshal(y)
		if err != nil {
			specErr = err
			return
		}
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			specErr = err
			return
		}
		c := jsonschema.NewCompiler()
		c.AssertFormat()
		if err := c.AddResource(specURL, doc); err != nil {
			specErr = err
			return
		}
		theSpec = &spec{doc: doc, compiler: c, cache: map[string]*jsonschema.Schema{}}
	})
	if specErr != nil {
		t.Fatal(specErr)
	}
	return theSpec
}

// at walks a JSON-pointer-ish path of keys through the document.
func (s *spec) at(keys ...string) any {
	var cur any = s.doc
	for _, k := range keys {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[k]
	}
	return cur
}

func escape(k string) string { return strings.NewReplacer("~", "~0", "/", "~1").Replace(k) }

// schemaAt compiles the schema at the given document keys.
func (s *spec) schemaAt(t testing.TB, keys ...string) *jsonschema.Schema {
	t.Helper()
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = escape(k)
	}
	ptr := specURL + "#/" + strings.Join(parts, "/")
	s.mu.Lock()
	defer s.mu.Unlock()
	if sc, ok := s.cache[ptr]; ok {
		return sc
	}
	sc, err := s.compiler.Compile(ptr)
	if err != nil {
		t.Fatalf("compile %s: %v", ptr, err)
	}
	s.cache[ptr] = sc
	return sc
}

func (s *spec) validate(t testing.TB, body []byte, keys ...string) error {
	t.Helper()
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return fmt.Errorf("not JSON: %v", err)
	}
	return s.schemaAt(t, keys...).Validate(v)
}

func (s *spec) errorCodeEnum() []string {
	var out []string
	if l, ok := s.at("components", "schemas", "ErrorCode", "enum").([]any); ok {
		for _, v := range l {
			out = append(out, v.(string))
		}
	}
	return out
}

// checkProblem asserts the invariants every error response must satisfy:
// documented schema, a code from the closed enum, the status the code table
// fixes, retryable per the code table, and next_action wherever the contract
// says one applies. It runs on EVERY problem the test suite produces.
func checkProblem(t testing.TB, rec *httptest.ResponseRecorder) {
	t.Helper()
	sp := loadSpec(t)
	if err := sp.validate(t, rec.Body.Bytes(), "components", "schemas", "Problem"); err != nil {
		t.Errorf("problem body violates the Problem schema: %v\n%s", err, rec.Body)
		return
	}
	var p contract.Problem
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	if !slices.Contains(sp.errorCodeEnum(), string(p.Code)) || !p.Code.Valid() {
		t.Errorf("code %q is not documented", p.Code)
	}
	if rec.Code != p.Code.HTTPStatus() || p.Status != rec.Code {
		t.Errorf("status %d / body status %d, code %s requires %d", rec.Code, p.Status, p.Code, p.Code.HTTPStatus())
	}
	if p.Type != p.Code.TypeURI() || p.Retryable != p.Code.Retryable() {
		t.Errorf("type/retryable do not match the code table: %+v", p)
	}
	if api.NextActionApplies(p.Code) && p.NextAction == nil {
		t.Errorf("code %s must carry next_action: %s", p.Code, rec.Body)
	}
	if p.NextAction != nil && !slices.Contains(api.NextActionKinds, p.NextAction.Kind) {
		t.Errorf("next_action kind %q is not documented", p.NextAction.Kind)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("problem must not be cacheable, got %q", rec.Header().Get("Cache-Control"))
	}
}

// responseSpec finds the documented response for status (explicit, else default).
func (s *spec) responseKey(path, method string, status int) (string, bool) {
	resps, _ := s.at("paths", path, method, "responses").(map[string]any)
	if _, ok := resps[strconv.Itoa(status)]; ok {
		return strconv.Itoa(status), true
	}
	if _, ok := resps["default"]; ok {
		return "default", true
	}
	return "", false
}

func TestOpenAPIDocumentIsConsistent(t *testing.T) {
	sp := loadSpec(t)
	if sp.doc["openapi"] != "3.1.0" {
		t.Fatalf("openapi %v", sp.doc["openapi"])
	}
	// Every $ref resolves, every schema compiles.
	schemas, _ := sp.at("components", "schemas").(map[string]any)
	for name := range schemas {
		sp.schemaAt(t, "components", "schemas", name)
	}
	// operationIds are unique.
	seen := map[string]bool{}
	for _, op := range allOps(sp) {
		if seen[op.id] {
			t.Errorf("duplicate operationId %s", op.id)
		}
		seen[op.id] = true
	}
	// The embedded document and /openapi.json agree.
	j, err := api.OpenAPIJSON()
	if err != nil {
		t.Fatal(err)
	}
	var served map[string]any
	if err := json.Unmarshal(j, &served); err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(served)
	b, _ := json.Marshal(sp.doc)
	var ja, jb any
	_ = json.Unmarshal(a, &ja)
	_ = json.Unmarshal(b, &jb)
	if fmt.Sprint(ja) != fmt.Sprint(jb) {
		t.Error("/openapi.json differs from api/openapi.yaml")
	}
}

type opInfo struct {
	id, method, path string
	tags             []string
}

func allOps(sp *spec) []opInfo {
	var out []opInfo
	paths, _ := sp.at("paths").(map[string]any)
	for path, item := range paths {
		im, _ := item.(map[string]any)
		for method, o := range im {
			om, ok := o.(map[string]any)
			if !ok || !slices.Contains([]string{"get", "post", "put", "delete", "patch", "head"}, method) {
				continue
			}
			info := opInfo{id: om["operationId"].(string), method: method, path: path}
			if tags, ok := om["tags"].([]any); ok {
				for _, tg := range tags {
					info.tags = append(info.tags, tg.(string))
				}
			}
			out = append(out, info)
		}
	}
	slices.SortFunc(out, func(a, b opInfo) int { return strings.Compare(a.id, b.id) })
	return out
}

// templateRE turns "/v1/approvals/{id}/decide" into a matcher for concrete paths.
func templateRE(path string) *regexp.Regexp {
	re := regexp.QuoteMeta(path)
	re = regexp.MustCompile(`\\\{[^}]+\\\}`).ReplaceAllString(re, `[^/]+`)
	return regexp.MustCompile("^" + re + "$")
}

// mediaOK reports whether the response content type is documented for key.
func (s *spec) mediaOK(path, method, key string, rec *httptest.ResponseRecorder) (string, bool) {
	content, _ := s.at("paths", path, method, "responses", key, "content").(map[string]any)
	ct := rec.Header().Get("Content-Type")
	if len(content) == 0 {
		return ct, rec.Body.Len() == 0
	}
	mt, _, _ := mime.ParseMediaType(ct)
	_, ok := content[mt]
	return mt, ok
}
