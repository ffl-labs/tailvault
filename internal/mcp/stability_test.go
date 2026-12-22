// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package mcp_test

// Stability snapshot of the MCP tool surface (docs/stability.md): tool names,
// input schemas and annotations. Descriptions are excluded (they embed the
// caller's policy summary and are prose). Additive changes: regenerate with
//
//	TAILVAULT_UPDATE_GOLDEN=1 go test ./internal/mcp -run Stability
//
// Removing/renaming a tool or parameter needs the deprecation policy first.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func TestStabilityMCPToolSchemas(t *testing.T) {
	e := newEnv(t)
	cs := e.bootstrap().connect(t)
	res, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	type tool struct {
		Name        string `json:"name"`
		InputSchema any    `json:"inputSchema"`
		Annotations any    `json:"annotations,omitempty"`
	}
	var tools []tool
	for _, tl := range res.Tools {
		tools = append(tools, tool{tl.Name, tl.InputSchema, tl.Annotations})
	}
	// Descriptions are prose and may be reworded freely; the contract is the structure.
	for i := range tools {
		tools[i].InputSchema = stripDescriptions(tools[i].InputSchema)
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	// json.Marshal sorts map keys, so the output is deterministic.
	got, err := json.MarshalIndent(tools, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	path := filepath.Join("testdata", "stability", "mcp-tools.golden.json")
	if os.Getenv("TAILVAULT_UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (create with TAILVAULT_UPDATE_GOLDEN=1)", err)
	}
	if string(want) != string(got) {
		t.Errorf("MCP tool surface changed vs %s. Additive: regenerate with TAILVAULT_UPDATE_GOLDEN=1. Removal/rename: follow the deprecation policy in docs/stability.md.\n--- now ---\n%s", path, got)
	}
}

// stripDescriptions round-trips v through JSON and drops every string
// "description" annotation.
func stripDescriptions(v any) any {
	b, _ := json.Marshal(v)
	var m any
	_ = json.Unmarshal(b, &m)
	var walk func(any) any
	walk = func(x any) any {
		switch x := x.(type) {
		case map[string]any:
			if _, ok := x["description"].(string); ok {
				delete(x, "description")
			}
			for k, c := range x {
				x[k] = walk(c)
			}
		case []any:
			for i, c := range x {
				x[i] = walk(c)
			}
		}
		return x
	}
	return walk(m)
}
