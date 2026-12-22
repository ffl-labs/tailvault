// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"io"
	"log/slog"
)

func nopLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
