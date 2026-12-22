// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package integrations embeds the framework templates shipped in this
// directory so `tailvault skill install` and people copying files read the
// same source of truth.
package integrations

import "embed"

// FS holds the template tree. Paths are relative to this directory.
//
//go:embed all:_shared all:claude-code all:codex all:mcp-generic all:github-actions all:systemd
var FS embed.FS
