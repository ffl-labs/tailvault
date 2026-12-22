// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/cli"
	"github.com/ffl-labs/tailvault/internal/cli/clitest"
	"github.com/ffl-labs/tailvault/internal/contract"
)

func rawEnv(t *testing.T, v *realVault, stdin io.Reader, out, errw io.Writer, ctx context.Context) *cli.Env {
	dir := filepath.Join(t.TempDir(), "cfg")
	v.enrollCLI(t, dir)
	return &cli.Env{Ctx: ctx, Stdin: stdin, Stdout: out, Stderr: errw, Now: v.clock.Now,
		Getenv: func(k string) string {
			return map[string]string{contract.EnvConfigDir: dir, contract.EnvURL: v.srv.URL}[k]
		}}
}

// SIGINT/SIGTERM cancel ctx; the bridge must exit even though stdin stays open.
func TestBridgeExitsOnCancelWithOpenStdin(t *testing.T) {
	inR, inW := io.Pipe()
	defer inW.Close()
	ctx, cancel := context.WithCancel(context.Background())
	e := rawEnv(t, newRealVault(t), inR, io.Discard, io.Discard, ctx)
	done := make(chan error, 1)
	go func() { done <- cli.RunMCP(e, nil) }()
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("bridge did not exit on cancel while stdin was open")
	}
}

// An oversized message is rejected with invalid_request and the bridge keeps
// serving the next message.
func TestBridgeSurvivesOversizedMessage(t *testing.T) {
	var in bytes.Buffer
	in.WriteString(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"x":"`)
	in.WriteString(strings.Repeat("a", 9<<20))
	in.WriteString("\"}}\n")
	in.WriteString(`{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n")
	var out, errw syncBuf
	e := rawEnv(t, newRealVault(t), &in, &out, &errw, context.Background())
	if err := cli.RunMCP(e, nil); err != nil {
		t.Fatalf("RunMCP: %v", err)
	}
	o := out.String()
	if !strings.Contains(o, `"id":7`) || !strings.Contains(o, `"code":"invalid_request"`) {
		t.Fatalf("no invalid_request error for oversized id 7: %s", o)
	}
	if !strings.Contains(o, `"id":2`) || !strings.Contains(o, `"result"`) {
		t.Fatalf("ping after oversized message was not answered: %s", o)
	}
	if !strings.Contains(errw.String(), "invalid_request") {
		t.Fatalf("stderr lacks the problem code: %s", errw.String())
	}
}

// notifications/cancelled aborts the matching in-flight forward locally.
func TestBridgeCancelNotificationAbortsInflightForward(t *testing.T) {
	v := clitest.New(t)
	rg := &rig{t: t, v: v, dir: filepath.Join(t.TempDir(), "cfg")}
	rg.env = map[string]string{contract.EnvConfigDir: rg.dir, contract.EnvURL: v.URL()}
	rg.base = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}
	rg.enrolled()
	aborted := make(chan bool, 1)
	v.Agent("POST /mcp", func(w http.ResponseWriter, r *http.Request, _ string) {
		b, _ := io.ReadAll(r.Body)
		if !bytes.Contains(b, []byte(`"id":5`)) {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		select {
		case <-r.Context().Done():
			aborted <- true
		case <-time.After(10 * time.Second):
			aborted <- false
		}
	})
	rg.stdin = `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"whoami"}}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":5}}` + "\n"
	start := time.Now()
	if err := rg.run(cli.RunMCP); err != nil {
		t.Fatal(err)
	}
	select {
	case ok := <-aborted:
		if !ok {
			t.Fatal("forward ran to the upstream timeout")
		}
	default: // cancelled before the POST reached the vault
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("in-flight forward was not aborted by notifications/cancelled")
	}
}
