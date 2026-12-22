// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// EnvDownloadDir names the directory the server serves /download/* from.
const EnvDownloadDir = "TAILVAULT_DOWNLOAD_DIR"

// DefaultDownloadDir is where the container image keeps the CLI matrix.
const DefaultDownloadDir = "/usr/share/tailvault/download"

// MaxDownloadBytes is the per-file size budget. A larger file is not served
// (a mis-built or swapped file cannot turn the endpoint into a bulk file host).
const MaxDownloadBytes = 128 << 20

// DownloadFiles is the closed set of names served under /download/.
var DownloadFiles = func() []string {
	var out []string
	for _, goos := range []string{"linux", "darwin", "windows"} {
		for _, arch := range []string{"amd64", "arm64"} {
			out = append(out, "tailvault-"+goos+"-"+arch)
		}
	}
	return append(out, "SHA256SUMS")
}()

var downloadName = regexp.MustCompile(`^(tailvault-(linux|darwin|windows)-(amd64|arm64)|SHA256SUMS)$`)

// getDownload serves one of the prebuilt CLI binaries or SHA256SUMS. It is
// unauthenticated and read-only: the binary is not secret, and an agent needs
// it before it can enroll. Only names in the closed set above are served, from
// a regular file directly inside the configured directory.
func (s *Server) getDownload(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !downloadName.MatchString(name) || s.cfg.DownloadDir == "" {
		fail(w, contract.NewProblem(contract.CodeNotFound, "no such download"))
		return
	}
	f, err := os.Open(filepath.Join(s.cfg.DownloadDir, name))
	if err != nil {
		fail(w, contract.NewProblem(contract.CodeNotFound, "this vault does not ship "+name+"; build the CLI from source or use a release"))
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		fail(w, contract.NewProblem(contract.CodeNotFound, "no such download"))
		return
	}
	if st.Size() > MaxDownloadBytes {
		s.log.Error("api: download file exceeds size budget", "name", name, "size", st.Size())
		fail(w, contract.NewProblem(contract.CodeNotFound, "no such download"))
		return
	}
	h := w.Header()
	if name == "SHA256SUMS" {
		h.Set("Content-Type", "text/plain; charset=utf-8")
	} else {
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	}
	h.Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	h.Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, io.LimitReader(f, MaxDownloadBytes))
	}
}

func downloadDirFromEnv() string {
	if d, ok := os.LookupEnv(EnvDownloadDir); ok {
		return d // an explicitly empty value disables downloads
	}
	return DefaultDownloadDir
}
