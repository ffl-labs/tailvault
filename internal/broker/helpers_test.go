// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"compress/gzip"
	"encoding/json"
	"io"
)

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

func gzipWriter(w io.Writer) *gzip.Writer { return gzip.NewWriter(w) }
