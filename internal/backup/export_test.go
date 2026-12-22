// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup

import (
	"net/http"
	"time"
)

// SignV4ForTest exposes the SigV4 signer to external tests (AWS vector).
func SignV4ForTest(req *http.Request, payloadHash, region, ak, sk, token string, now time.Time) {
	signV4(req, payloadHash, region, ak, sk, token, now)
}
