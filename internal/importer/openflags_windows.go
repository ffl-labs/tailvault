// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

//go:build windows

package importer

// Windows has no O_NOFOLLOW/O_NONBLOCK open flags. The importer is an
// operator-side local tool; the Windows build exists so the agent CLI can be
// cross-compiled.
const (
	oNoFollow = 0
	oNonBlock = 0
)
