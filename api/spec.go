// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package apispec embeds the OpenAPI 3.1 source of truth so the server can
// serve it at /openapi.json and tests can generate contract tests from it.
package apispec

import _ "embed"

// YAML is api/openapi.yaml.
//
//go:embed openapi.yaml
var YAML []byte
