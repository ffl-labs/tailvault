// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package migrations embeds the goose SQL migrations for the Tailvault store.
package migrations

import "embed"

// FS holds the *.sql migration files (goose format).
//
//go:embed *.sql
var FS embed.FS
