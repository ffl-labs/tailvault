// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// JSON-RPC error code used for transport/auth failures; the Tailvault problem
// code travels in error.data.code.
const rpcServerError = -32000

// maxSSEEvent bounds one buffered SSE event (and one JSON response).
const maxSSEEvent = 16 << 20

// RunMCP implements `tailvault mcp`: a stdio MCP server that forwards every
// JSON-RPC message to the vault's /mcp (Streamable HTTP), creating and
// refreshing the agent session and signing each request with the enrolled key.
// Stock MCP clients (Claude Code, MCP Inspector) can then use the vault
// without being able to produce Tailvault-Signature themselves.
//
// stdout carries only MCP messages. stderr carries only short diagnostics and
// never a token, key, request body or response body.
func RunMCP(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault mcp", flag.ContinueOnError)
	urlFlag := fs.String("url", "", "vault base URL (default: $TAILVAULT_URL or the enrolled config)")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef("usage: tailvault mcp [--url URL]   (e.g. claude mcp add tailvault -- tailvault mcp)")
	}
	c, err := e.NewAgentClient(*urlFlag)
	if err != nil {
		return err
	}
	b := &mcpBridge{c: c, out: e.Stdout, errw: e.Stderr}
	in := e.Stdin
	if in == nil {
		in = strings.NewReader("")
	}
	return b.serve(e.ctx(), in)
}

type mcpBridge struct {
	c    *Client
	out  io.Writer
	errw io.Writer

	wmu sync.Mutex // serialises stdout and stderr writes

	inflight sync.Map // canonical JSON-RPC id -> context.CancelFunc

	smu     sync.Mutex
	session string // Mcp-Session-Id, if the server ever issues one
}

// rpcHead is the part of a JSON-RPC message the bridge needs.
type rpcHead struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
}

// forward sends one client message to the vault and relays the reply.
func (b *mcpBridge) forward(ctx context.Context, msg []byte) {
	var head rpcHead
	isBatch := len(msg) > 0 && msg[0] == '['
	if !isBatch {
		if err := json.Unmarshal(msg, &head); err != nil {
			b.emit(rpcError(nil, "invalid_request", "message is not valid JSON-RPC", nil))
			return
		}
	}
	hdr := http.Header{
		"Content-Type": {"application/json"},
		"Accept":       {"application/json, text/event-stream"},
	}
	b.smu.Lock()
	if b.session != "" {
		hdr.Set("Mcp-Session-Id", b.session)
	}
	b.smu.Unlock()

	// c.do creates/refreshes the session, signs the request and, on
	// session_expired, renews the session once and re-signs.
	resp, err := b.c.do(ctx, request{method: http.MethodPost, target: "/mcp", body: msg, header: hdr, mode: authAgent})
	if err != nil {
		b.fail(head, err)
		return
	}
	defer resp.Body.Close()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		b.smu.Lock()
		b.session = sid
		b.smu.Unlock()
	}
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		p := parseProblem(resp.Header, raw, resp.StatusCode)
		if _, ok := tryParseProblem(resp.Header, raw); !ok && resp.StatusCode < 500 && p.Code == contract.CodeInternal {
			// A plain-text 4xx from the MCP SDK is a client error, not an
			// internal/retryable one.
			p = contract.Problemf(contract.CodeInvalidRequest, "vault rejected the MCP message (HTTP %d)", resp.StatusCode)
		}
		b.fail(head, p)
		return
	}
	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		return // notification / response accepted; nothing to relay
	}
	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mt == "text/event-stream" {
		if err := b.relaySSE(resp.Body); err != nil && ctx.Err() == nil {
			b.fail(head, localProblem("response stream interrupted"))
		}
		return
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSSEEvent+1))
	if err != nil || len(raw) > maxSSEEvent {
		b.fail(head, localProblem("could not read the vault's response"))
		return
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return
	}
	b.emitJSON(raw, head)
}

// relaySSE streams each SSE event's data to stdout as one JSON-RPC message
// as soon as the event is complete.
func (b *mcpBridge) relaySSE(r io.Reader) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxSSEEvent)
	var data [][]byte
	flush := func() {
		if len(data) > 0 {
			b.emitJSON(bytes.Join(data, []byte("\n")), rpcHead{})
			data = nil
		}
	}
	for sc.Scan() {
		line := sc.Bytes()
		switch {
		case len(line) == 0:
			flush()
		case line[0] == ':':
		case bytes.HasPrefix(line, []byte("data:")):
			data = append(data, bytes.TrimPrefix(bytes.TrimPrefix(line, []byte("data:")), []byte(" ")))
		}
	}
	flush()
	return sc.Err()
}

// emitJSON writes a server message as a single line (stdio framing forbids
// embedded newlines).
func (b *mcpBridge) emitJSON(raw []byte, head rpcHead) {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		b.fail(head, localProblem("vault sent an unreadable MCP message"))
		return
	}
	b.emit(buf.Bytes())
}

func (b *mcpBridge) emit(line []byte) {
	b.wmu.Lock()
	defer b.wmu.Unlock()
	_, _ = b.out.Write(append(append([]byte(nil), line...), '\n'))
}

func localProblem(msg string) *contract.Problem {
	return contract.NewProblem(contract.CodeInternal, msg)
}

// fail maps err to a JSON-RPC error (when the message had an id, so the
// client is not left waiting) and logs only the problem code to stderr.
func (b *mcpBridge) fail(head rpcHead, err error) {
	var p *contract.Problem
	if !errors.As(err, &p) {
		var xe *ExitError
		msg := "bridge failure"
		if errors.As(err, &xe) {
			msg = xe.Msg
		}
		p = localProblem(msg)
	}
	b.wmu.Lock()
	fmt.Fprintf(b.errw, "tailvault mcp: %s (%s)\n", p.Code, headMethod(head))
	b.wmu.Unlock()
	if len(head.ID) == 0 || string(head.ID) == "null" {
		return // notification or unparseable: nothing to answer
	}
	b.emit(rpcError(head.ID, string(p.Code), p.Error(), p))
}

func headMethod(h rpcHead) string {
	if h.Method == "" {
		return "-"
	}
	return h.Method
}

// rpcError builds a JSON-RPC error line. data.code is the stable Tailvault
// problem code; data.problem is the (secret-free) problem document.
func rpcError(id json.RawMessage, code, message string, p *contract.Problem) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	data := map[string]any{"code": code}
	if p != nil {
		data["problem"] = p
	}
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": rpcServerError, "message": message, "data": data},
	})
	return b
}
