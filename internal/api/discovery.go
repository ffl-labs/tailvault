// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"

	"go.yaml.in/yaml/v3"

	apispec "github.com/ffl-labs/tailvault/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

//go:embed llms.txt
var llmsTxt string

// LLMSTxt is the one-page operating manual served at /llms.txt.
func LLMSTxt() string { return llmsTxt }

var (
	specOnce sync.Once
	specJSON []byte
	specErr  error
)

// OpenAPIJSON returns api/openapi.yaml converted to JSON.
func OpenAPIJSON() ([]byte, error) {
	specOnce.Do(func() {
		var doc any
		if err := yaml.Unmarshal(apispec.YAML, &doc); err != nil {
			specErr = fmt.Errorf("api: parse openapi.yaml: %w", err)
			return
		}
		specJSON, specErr = json.Marshal(doc)
	})
	return specJSON, specErr
}

func (s *Server) getLLMS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write([]byte(llmsTxt))
}

func (s *Server) getOpenAPI(w http.ResponseWriter, _ *http.Request) {
	b, err := OpenAPIJSON()
	if err != nil {
		fail(w, contract.NewProblem(contract.CodeInternal, ""))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(b)
}
