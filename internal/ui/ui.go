// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// Package ui serves the embedded operator UI (built from /ui with Vite) under /ui/*.
//
// The build output in dist/ is committed so `go build ./...` works without Node;
// regenerate it with `make ui` (cd ui && npm ci && npm run build).
package ui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var dist embed.FS

// Prefix is the URL path the UI is mounted at.
const Prefix = "/ui/"

// csp forbids inline scripts and any third-party origin. style-src allows
// inline styles because Motion animates via style attributes.
const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// Handler serves the UI. Mount it at "/ui/" (or use Mount).
// Unknown extension-less paths fall back to index.html so client-side routes
// survive a reload; unknown asset paths (anything with a file extension) 404.
func Handler() http.Handler {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err) // dist is embedded at build time
	}
	return handler(sub)
}

// Mount registers the handler on mux for /ui and /ui/*.
func Mount(mux *http.ServeMux) {
	mux.Handle(Prefix, Handler())
	mux.Handle("/ui", http.RedirectHandler(Prefix, http.StatusMovedPermanently))
}

func handler(root fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !strings.HasPrefix(r.URL.Path, Prefix) {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")

		// path.Clean on a rooted path removes any ".." so fs.FS never sees traversal.
		name := strings.TrimPrefix(path.Clean("/"+strings.TrimPrefix(r.URL.Path, Prefix)), "/")
		if name == "" {
			name = "index.html"
		}
		if st, err := fs.Stat(root, name); err != nil || st.IsDir() {
			if path.Ext(name) != "" {
				http.NotFound(w, r)
				return
			}
			name = "index.html"
		}
		// Hashed bundles are immutable; everything else (index.html) must revalidate
		// so a new build is picked up.
		if strings.HasPrefix(name, "assets/") {
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			h.Set("Cache-Control", "no-cache")
		}
		http.ServeFileFS(w, r, root, name)
	})
}
