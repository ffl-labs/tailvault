// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package importer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Placeholder replaces an imported value in its source file.
const Placeholder = "tailvault-placeholder"

// RewriteResult reports what happened to one file. It never carries values.
type RewriteResult struct {
	File     string   `json:"file"`
	Backup   string   `json:"backup,omitempty"`
	Replaced int      `json:"replaced"`
	Skipped  string   `json:"skipped,omitempty"` // why the file was left alone
	Targets  []string `json:"targets,omitempty"` // vault paths of the replaced values
}

// RewriteTarget pairs a candidate with the vault path it was imported to.
type RewriteTarget struct {
	C      Candidate
	Target string
}

// Rewrite replaces the value of every target in its source file with
// Placeholder, after writing a backup copy. Per file it refuses (and leaves
// the file untouched) when the file is a symlink, is tracked by git (unless
// force), changed since the scan, or has no safe in-place span.
//
// root is the scan root (the directory the candidates' File paths are
// relative to).
func Rewrite(root string, targets []RewriteTarget, force bool) []RewriteResult {
	byFile := map[string][]RewriteTarget{}
	var order []string
	for _, t := range targets {
		if _, ok := byFile[t.C.File]; !ok {
			order = append(order, t.C.File)
		}
		byFile[t.C.File] = append(byFile[t.C.File], t)
	}
	sort.Strings(order)
	var out []RewriteResult
	for _, f := range order {
		out = append(out, rewriteFile(root, f, byFile[f], force))
	}
	return out
}

func rewriteFile(root, rel string, ts []RewriteTarget, force bool) RewriteResult {
	res := RewriteResult{File: rel}
	skip := func(why string) RewriteResult { res.Skipped = why; return res }

	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return skip("cannot resolve scan root")
	}
	if st, err := os.Stat(realRoot); err == nil && !st.IsDir() { // root was a single file
		realRoot = filepath.Dir(realRoot)
	}
	abs := filepath.Join(realRoot, filepath.FromSlash(rel))
	// Neither the file nor any directory above it may have been swapped for a
	// symlink since the scan.
	if r, err := filepath.EvalSymlinks(abs); err != nil || r != abs {
		return skip("path resolves through a symbolic link; refusing")
	}
	if tracked, _ := gitTracked(abs); tracked && !force {
		return skip("file is tracked by git (or git state is unreadable); pass --force to rewrite it")
	}
	f, err := os.OpenFile(abs, os.O_RDONLY|oNoFollow|oNonBlock, 0)
	if err != nil {
		return skip("cannot open file")
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return skip("not a regular file")
	}
	var buf bytes.Buffer
	_, err = buf.ReadFrom(f)
	f.Close()
	if err != nil || buf.Len() > maxScanFile {
		return skip("cannot read file")
	}
	data := buf.Bytes()

	type span struct{ s, e int }
	var spans []span
	var used []RewriteTarget
	notSafe := 0
	for _, t := range ts {
		c := t.C
		if !c.Rewritable || c.start < 0 || c.end > len(data) || c.start > c.end || string(data[c.start:c.end]) != c.raw {
			notSafe++
			continue
		}
		spans = append(spans, span{c.start, c.end})
		used = append(used, t)
	}
	if len(spans) == 0 {
		return skip("no value can be replaced safely in place (the file changed since the scan or its format has no byte span); edit it manually")
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].s > spans[j].s })
	for i := 1; i < len(spans); i++ {
		if spans[i].e > spans[i-1].s {
			return skip("overlapping values; refusing")
		}
	}

	// Backup first, outside the work tree; O_EXCL so a backup is never clobbered.
	bak, err := writeBackup(realRoot, abs, data, st.Mode().Perm())
	if err != nil {
		return skip("cannot write backup (" + Clean(err.Error()) + "); file left unchanged")
	}
	res.Backup = bak

	out := append([]byte(nil), data...)
	for _, s := range spans {
		out = append(out[:s.s], append([]byte(Placeholder), out[s.e:]...)...)
	}
	tmp, err := os.CreateTemp(filepath.Dir(abs), ".tailvault-rewrite-*")
	if err != nil {
		res.Backup = ""
		_ = os.Remove(bak)
		return skip("cannot create temporary file")
	}
	fail := func(why string) RewriteResult {
		tmp.Close()
		_ = os.Remove(tmp.Name())
		return skip(why + "; file left unchanged (backup kept: " + res.Backup + ")")
	}
	if _, err := tmp.Write(out); err != nil {
		return fail("write failed")
	}
	if err := tmp.Chmod(st.Mode().Perm()); err != nil {
		return fail("chmod failed")
	}
	if err := tmp.Sync(); err != nil {
		return fail("sync failed")
	}
	if err := tmp.Close(); err != nil {
		return fail("close failed")
	}
	// Last check before the swap: still the same regular file.
	if st2, err := os.Lstat(abs); err != nil || st2.Mode()&os.ModeSymlink != 0 || !os.SameFile(st, st2) {
		_ = os.Remove(tmp.Name())
		return skip("file was replaced during the rewrite; left unchanged (backup kept: " + res.Backup + ")")
	}
	if err := os.Rename(tmp.Name(), abs); err != nil {
		_ = os.Remove(tmp.Name())
		return skip("rename failed; file left unchanged")
	}
	res.Replaced = len(spans)
	for _, t := range used {
		res.Targets = append(res.Targets, t.Target)
	}
	sort.Strings(res.Targets)
	if notSafe > 0 {
		res.Skipped = fmt.Sprintf("%d value(s) could not be replaced in place; edit them manually", notSafe)
	}
	return res
}

// backupDir is where originals are kept: outside any work tree, so a
// `git add -A` cannot commit them. $TAILVAULT_BACKUP_DIR overrides
// $XDG_STATE_HOME/tailvault/import-backups (default ~/.local/state/...).
func backupDir() (string, error) {
	d := os.Getenv("TAILVAULT_BACKUP_DIR")
	if d == "" {
		sh := os.Getenv("XDG_STATE_HOME")
		if sh == "" {
			h, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			sh = filepath.Join(h, ".local", "state")
		}
		d = filepath.Join(sh, "tailvault", "import-backups")
	}
	if !filepath.IsAbs(d) {
		return "", fmt.Errorf("backup directory must be absolute")
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", err
	}
	st, err := os.Lstat(d)
	if err != nil || !st.IsDir() {
		return "", fmt.Errorf("backup directory is not a directory")
	}
	if err := os.Chmod(d, 0o700); err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(d)
}

func inside(root, p string) bool {
	r, err := filepath.Rel(root, p)
	return err == nil && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator))
}

func writeBackup(root, path string, data []byte, perm os.FileMode) (string, error) {
	dir, err := backupDir()
	if err != nil {
		return "", err
	}
	if inside(root, dir) {
		return "", fmt.Errorf("backup directory %s is inside the scanned tree; set TAILVAULT_BACKUP_DIR elsewhere", dir)
	}
	sum := sha256.Sum256([]byte(path))
	base := hex.EncodeToString(sum[:4]) + "-" + filepath.Base(path)
	for n := 0; n < 100; n++ {
		name := filepath.Join(dir, base+".tailvault-bak")
		if n > 0 {
			name = filepath.Join(dir, fmt.Sprintf("%s.tailvault-bak.%d", base, n))
		}
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|oNoFollow, 0o600)
		if os.IsExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		if _, err := f.Write(data); err != nil {
			f.Close()
			_ = os.Remove(name)
			return "", err
		}
		if err := f.Sync(); err != nil {
			f.Close()
			_ = os.Remove(name)
			return "", err
		}
		return name, f.Close()
	}
	return "", fmt.Errorf("too many existing backups")
}

// RunHint is the usage line printed after a rewrite.
func RunHint(targets []string) string {
	return "the values now live in Tailvault at " + strings.Join(targets, ", ") +
		"; define a service/lease for them in your policy and start the program with `tailvault run --lease <name> -- <command>` (or fetch through `tailvault curl <service> <path>`)"
}
