// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package importer

// TestingGitTracked exposes gitTracked to the tests.
func TestingGitTracked(p string) bool { t, _ := gitTracked(p); return t }
