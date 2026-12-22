// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sync"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// stdinLine is one result of the stdin reader goroutine.
type stdinLine struct {
	msg      []byte
	tooLarge bool
	prefix   []byte // first bytes of an oversized line, for id recovery
	err      error
}

func (b *mcpBridge) serve(ctx context.Context, in io.Reader) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	// Read stdin on its own goroutine so cancellation (SIGINT/SIGTERM) is
	// observed even while stdin is idle. The reader goroutine may stay blocked
	// in Read after we return; the process is exiting at that point.
	lines := make(chan stdinLine)
	go func() {
		defer close(lines)
		rd := bufio.NewReaderSize(in, 64<<10)
		for {
			l := readLine(rd, maxBody)
			select {
			case lines <- l:
			case <-ctx.Done():
				return
			}
			if l.err != nil {
				return
			}
		}
	}()
	var readErr error
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case l, ok := <-lines:
			if !ok {
				break loop
			}
			if l.tooLarge {
				b.rejectOversized(l.prefix)
			} else if m := bytes.TrimSpace(l.msg); len(m) > 0 {
				msg := append([]byte(nil), m...)
				fctx, done := b.track(ctx, msg)
				wg.Add(1)
				go func() {
					defer wg.Done()
					b.forward(fctx, msg)
					done()
				}()
			}
			if l.err != nil {
				if !errors.Is(l.err, io.EOF) {
					readErr = l.err
				}
				break loop
			}
		}
	}
	if ctx.Err() != nil {
		cancel() // abort in-flight forwards
	}
	wg.Wait()
	if readErr != nil {
		return localf("read stdin: %v", readErr)
	}
	return nil
}

// rejectOversized reports a dropped oversized message: always on stderr (code
// only), and on stdout as a JSON-RPC error when its id can be recovered.
func (b *mcpBridge) rejectOversized(prefix []byte) {
	p := contract.Problemf(contract.CodeInvalidRequest, "message exceeds the %d byte limit", maxBody)
	b.wmu.Lock()
	fmt.Fprintf(b.errw, "tailvault mcp: %s (message too large)\n", p.Code)
	b.wmu.Unlock()
	if id := recoverID(prefix); len(id) > 0 {
		b.emit(rpcError(id, string(p.Code), p.Error(), p))
	}
}

var idPrefixRE = regexp.MustCompile(`^\s*\{\s*(?:"jsonrpc"\s*:\s*"[^"]*"\s*,\s*)?"id"\s*:\s*(-?[0-9]+|"[^"\\]{0,128}")`)

// recoverID extracts a JSON-RPC id from the head of an oversized line when the
// id is serialised first (the common case); otherwise nil.
func recoverID(prefix []byte) json.RawMessage {
	if m := idPrefixRE.FindSubmatch(prefix); m != nil {
		return json.RawMessage(m[1])
	}
	return nil
}

// readLine reads one newline-terminated message. A line longer than max is
// discarded through its newline and flagged tooLarge so the stream stays in
// sync.
func readLine(rd *bufio.Reader, max int) stdinLine {
	var buf, prefix []byte
	big := false
	for {
		chunk, err := rd.ReadSlice('\n')
		if !big {
			buf = append(buf, chunk...)
			if len(buf) > max {
				big = true
				prefix = append([]byte(nil), buf[:min(len(buf), 4096)]...)
				buf = nil
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if big {
			return stdinLine{tooLarge: true, prefix: prefix, err: err}
		}
		return stdinLine{msg: buf, err: err}
	}
}

// track registers a request's cancel func under its id so a later
// notifications/cancelled aborts the in-flight forward locally (the vault is
// stateless, so the forwarded notification alone cannot cancel anything). The
// notification itself is still forwarded.
func (b *mcpBridge) track(ctx context.Context, msg []byte) (context.Context, func()) {
	nop := func() {}
	if len(msg) == 0 || msg[0] == '[' {
		return ctx, nop
	}
	var h struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			RequestID json.RawMessage `json:"requestId"`
		} `json:"params"`
	}
	if json.Unmarshal(msg, &h) != nil {
		return ctx, nop
	}
	if h.Method == "notifications/cancelled" && len(h.Params.RequestID) > 0 {
		if c, ok := b.inflight.LoadAndDelete(string(bytes.TrimSpace(h.Params.RequestID))); ok {
			c.(context.CancelFunc)()
		}
		return ctx, nop
	}
	if h.Method == "" || len(h.ID) == 0 || string(h.ID) == "null" {
		return ctx, nop
	}
	key := string(bytes.TrimSpace(h.ID))
	cctx, cancel := context.WithCancel(ctx)
	b.inflight.Store(key, context.CancelFunc(cancel))
	return cctx, func() { cancel(); b.inflight.Delete(key) }
}
