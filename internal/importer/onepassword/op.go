// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package onepassword

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

var idRe = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)

// Live reads the vault through the `op` CLI (op item list/get --format json).
// It uses whatever session the user already has (an `op signin` session or
// $OP_SERVICE_ACCOUNT_TOKEN) from the environment; nothing is passed on argv
// but fixed words and validated item ids.
type Live struct {
	Bin     string   // default "op", resolved through PATH
	Vault   string   // optional: restrict to one vault (name or id)
	Environ []string // default os.Environ()
	Timeout time.Duration
}

// cappedBuffer stops accepting data (and fails the write) past max, which
// makes os/exec kill nothing but lets us abort the command via context.
type cappedBuffer struct {
	buf    bytes.Buffer
	max    int
	over   bool
	cancel context.CancelFunc
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > c.max {
		c.over = true
		if c.cancel != nil {
			c.cancel()
		}
		return 0, errors.New("output too large")
	}
	return c.buf.Write(p)
}

func (l Live) run(ctx context.Context, args ...string) ([]byte, error) {
	bin := l.Bin
	if bin == "" {
		bin = "op"
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		return nil, errors.New("the 1Password CLI (`op`) was not found in PATH")
	}
	to := l.Timeout
	if to == 0 {
		to = 90 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	cmd := exec.CommandContext(cctx, path, args...)
	env := l.Environ
	if env == nil {
		env = os.Environ()
	}
	cmd.Env = env
	// Own process group: on timeout the whole tree dies, and WaitDelay stops
	// a surviving descendant that holds the pipes from blocking Run.
	ownProcessGroup(cmd)
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = nil // /dev/null: op must not prompt on our stdin
	out := &cappedBuffer{max: maxLiveBytes, cancel: cancel}
	stderr := &headBuffer{max: 4096}
	cmd.Stdout, cmd.Stderr = out, stderr
	err = cmd.Run()
	if out.over {
		return nil, errors.New("`op` produced more output than the importer accepts")
	}
	if err != nil {
		if cctx.Err() != nil {
			return nil, errors.New("`op` timed out")
		}
		msg := firstLine(stderr.buf.String())
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return nil, fmt.Errorf("`op %s` failed (exit %d): %s", args[0]+" "+args[1], ee.ExitCode(), msg)
		}
		return nil, fmt.Errorf("could not run `op`: %v", errors.Unwrap(err))
	}
	return out.buf.Bytes(), nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

type opListItem struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Vault struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"vault"`
}

type opItem struct {
	ID     string                `json:"id"`
	Title  string                `json:"title"`
	Vault  struct{ Name string } `json:"vault"`
	Fields []struct {
		ID      string `json:"id"`
		Type    string `json:"type"`
		Purpose string `json:"purpose"`
		Label   string `json:"label"`
		Value   any    `json:"value"`
	} `json:"fields"`
}

// Fetch lists and reads every item.
func (l Live) Fetch(ctx context.Context) ([]item, error) {
	args := []string{"item", "list", "--format", "json"}
	if l.Vault != "" {
		args = append(args, "--vault="+l.Vault)
	}
	b, err := l.run(ctx, args...)
	if err != nil {
		return nil, err
	}
	var list []opListItem
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, errors.New("`op item list` did not return JSON")
	}
	if len(list) > maxLiveItems {
		return nil, fmt.Errorf("more than %d items", maxLiveItems)
	}
	var out []item
	for _, li := range list {
		if !idRe.MatchString(li.ID) {
			return nil, errors.New("`op` returned an item id the importer does not accept")
		}
		gargs := []string{"item", "get", li.ID, "--format", "json"}
		if li.Vault.ID != "" && idRe.MatchString(li.Vault.ID) {
			gargs = append(gargs, "--vault="+li.Vault.ID)
		}
		b, err := l.run(ctx, gargs...)
		if err != nil {
			return nil, err
		}
		var oi opItem
		if err := json.Unmarshal(b, &oi); err != nil {
			return nil, errors.New("`op item get` did not return JSON")
		}
		it := item{vault: oi.Vault.Name, id: oi.ID, title: oi.Title}
		if it.vault == "" {
			it.vault = li.Vault.Name
		}
		if it.title == "" {
			it.title = li.Title
		}
		for _, f := range oi.Fields {
			v, ok := f.Value.(string)
			if !ok || v == "" {
				continue
			}
			name := f.Label
			if name == "" {
				name = f.ID
			}
			switch {
			case f.Purpose == "NOTES":
				it.fields = append(it.fields, field{name: "notes", value: v, notes: true, kind: contract.SecretGeneric})
			case f.Purpose == "PASSWORD":
				it.fields = append(it.fields, field{name: "password", value: v, secret: true, kind: contract.SecretPassword})
			case f.Type == "OTP":
				it.fields = append(it.fields, field{name: "totp", value: v, secret: true, kind: contract.SecretGeneric})
			case f.Type == "CONCEALED":
				it.fields = append(it.fields, field{name: name, value: v, secret: true})
			case f.Type == "STRING" || f.Type == "EMAIL" || f.Type == "URL" || f.Type == "PHONE":
				if f.Purpose == "USERNAME" {
					name = "username"
				}
				it.fields = append(it.fields, field{name: name, value: v})
			}
		}
		out = append(out, it)
	}
	return out, nil
}

// headBuffer keeps the first max bytes and silently drops the rest (stderr).
type headBuffer struct {
	buf bytes.Buffer
	max int
}

func (h *headBuffer) Write(p []byte) (int, error) {
	if room := h.max - h.buf.Len(); room > 0 {
		h.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}
