// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"net/http"
	"strings"
)

// forwardName is the name an inbound header is judged by and forwarded under.
// CGI/WSGI/PHP/Rack map "_" and "-" to the same variable, so the two are one
// name here (Tailscale_User_Login == Tailscale-User-Login).
func forwardName(raw string) string {
	return http.CanonicalHeaderKey(strings.ReplaceAll(raw, "_", "-"))
}
