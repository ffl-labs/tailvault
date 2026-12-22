// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// maxMappingBytes bounds a --secrets-from file: a mapping is names and paths
// (about 130 lines for the Hermes gateway), never a value store.
const maxMappingBytes = 1 << 20

var mappingPathRE = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)

// readSecretsFrom parses a `run --secrets-from` mapping file into the same
// "PATH=ENV_NAME" specs `--secret` takes. One `ENV_NAME=path` per line, `#`
// comments and blank lines ignored.
//
// Errors name the file and line number only and never echo a line: if an
// operator points this at a KEY=VALUE env file by mistake, the values must not
// land in stderr, logs or a journal. A mapping error fails closed (exit 2)
// before the vault is contacted or the child starts.
func readSecretsFrom(file string) ([]string, error) {
	if file == "-" {
		return nil, usagef("--secrets-from needs a file (stdin belongs to the child command)")
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, localf("--secrets-from: cannot read mapping file: %v", pathErr(err))
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, usagef("--secrets-from %s: not a regular file", file)
	}
	if st.Size() > maxMappingBytes {
		return nil, usagef("--secrets-from %s: too large for a name→path mapping (max %d bytes)", file, maxMappingBytes)
	}
	var specs []string
	seen := map[string]int{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 4096)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		env, path, ok := strings.Cut(line, "=")
		env, path = strings.TrimSpace(env), strings.TrimSpace(path)
		switch {
		case !ok || env == "" || path == "":
			return nil, usagef("--secrets-from %s line %d: want ENV_NAME=path", file, n)
		case checkEnvName(env) != nil:
			return nil, usagef("--secrets-from %s line %d: environment variable name is invalid or not allowed", file, n)
		case !mappingPathRE.MatchString(path) || hasDotSegment(path):
			return nil, usagef("--secrets-from %s line %d: secret path is invalid (segments of [A-Za-z0-9._-] joined by \"/\")", file, n)
		}
		if first, dup := seen[env]; dup {
			return nil, usagef("--secrets-from %s line %d: environment variable already mapped on line %d", file, n, first)
		}
		seen[env] = n
		specs = append(specs, path+"="+env)
	}
	if err := sc.Err(); err != nil {
		return nil, usagef("--secrets-from %s: unreadable mapping (line too long or not text)", file)
	}
	if len(specs) == 0 {
		return nil, usagef("--secrets-from %s: no mappings (refusing to start the command with nothing injected)", file)
	}
	return specs, nil
}

func hasDotSegment(p string) bool {
	for _, s := range strings.Split(p, "/") {
		if s == "." || s == ".." {
			return true
		}
	}
	return false
}

// pathErr drops everything but the operation and errno text.
func pathErr(err error) string {
	if pe, ok := err.(*os.PathError); ok {
		return pe.Err.Error()
	}
	return err.Error()
}

// retryUnavailable runs fetch, and while it fails only because the vault is
// sealed, rate limiting or unreachable, retries with exponential backoff (2s
// doubling to 30s) until retryFor has elapsed. Any other failure (denied, not
// found, invalid) is final at once: it will not fix itself, and retrying would
// only hide a policy mistake. Progress lines carry no secret data. retryFor<=0
// disables retrying. The final error is the last one fetch returned.
func (e *Env) retryUnavailable(retryFor time.Duration, fetch func() error) error {
	err := fetch()
	if err == nil || retryFor <= 0 {
		return err
	}
	var waited time.Duration // total backoff so far (the budget), not wall time
	delay := 2 * time.Second
	for retryableUnavailable(err) && e.ctx().Err() == nil {
		if waited+delay > retryFor {
			return err
		}
		fmt.Fprintf(e.Stderr, "tailvault: vault unavailable (%s); retrying in %s\n", unavailableReason(err), delay)
		e.sleep(e.ctx(), delay)
		waited += delay
		if delay *= 2; delay > 30*time.Second {
			delay = 30 * time.Second
		}
		err = fetch()
		if err == nil {
			return nil
		}
	}
	return err
}

func retryableUnavailable(err error) bool {
	switch contract.CodeOf(err) {
	case contract.CodeSealed, contract.CodeRateLimited:
		return true
	}
	var ee *ExitError
	return errors.As(err, &ee) && ee.Unreachable
}

func unavailableReason(err error) string {
	if c := contract.CodeOf(err); c == contract.CodeSealed || c == contract.CodeRateLimited {
		return string(c)
	}
	return "unreachable"
}
