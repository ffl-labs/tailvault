// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ffl-labs/tailvault/internal/contract"
)

var serviceNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// headers a caller may not set: ours (auth, signature, reason) and hop-by-hop
// or routing ones that would let a request escape its signed shape.
var reservedHeaders = map[string]bool{
	"authorization": true, "cookie": true, "host": true, "content-length": true,
	"transfer-encoding": true, "connection": true, "proxy-authorization": true,
	"tailvault-signature": true, "x-tailvault-reason": true,
}

// CurlResult is the --json output of `tailvault curl`.
type CurlResult struct {
	Status     int               `json:"status"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body"`
	BodyBase64 string            `json:"body_base64,omitempty"` // set instead of body for non-UTF-8 data
}

// RunCurl implements `tailvault curl <service> <path>`.
func RunCurl(e *Env, args []string) error {
	fs := flag.NewFlagSet("tailvault curl", flag.ContinueOnError)
	var method, data, out, reason string
	var include, fail, wait bool
	var hdrs multiFlag
	waitTimeout := fs.Duration("wait-timeout", 15*time.Minute, "give up waiting for an approval after this long")
	urlFlag := fs.String("url", "", "vault base URL")
	fs.StringVar(&method, "X", "", "HTTP method (default GET, or POST with -d)")
	fs.StringVar(&method, "request", "", "alias of -X")
	fs.StringVar(&data, "d", "", "request body; @file reads a file, @- reads stdin")
	fs.StringVar(&data, "data", "", "alias of -d")
	fs.Var(&hdrs, "H", "extra request header \"Name: value\" (repeatable)")
	fs.Var(&hdrs, "header", "alias of -H")
	fs.StringVar(&reason, "reason", "", "why this call is made (audited; shown to approvers)")
	fs.BoolVar(&include, "i", false, "print the status line and headers first")
	fs.BoolVar(&include, "include", false, "alias of -i")
	fs.BoolVar(&fail, "fail", false, "exit 1 when the upstream status is >= 400")
	fs.BoolVar(&wait, "wait", false, "if approval is required, wait for the decision and retry")
	fs.StringVar(&out, "o", "", "write the body to a file instead of stdout")
	pos, err := parseFlags(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return usagef("usage: tailvault curl <service> <path> [-X METHOD] [-d DATA] [-H 'K: V'] [--reason WHY] [--wait]")
	}
	svc, path := pos[0], pos[1]
	if !serviceNameRE.MatchString(svc) {
		return usagef("invalid service name %q", svc)
	}
	if strings.ContainsAny(path, "\r\n\x00 ") || strings.Contains(path, "#") {
		return usagef("invalid path %q (URL-encode spaces and '#')", path)
	}
	target := "/b/" + svc + "/" + strings.TrimLeft(path, "/")
	m := strings.ToUpper(method)
	var body []byte
	if data != "" {
		switch {
		case data == "@-":
			body, err = e.readInput("-")
		case strings.HasPrefix(data, "@"):
			body, err = e.readInput(data[1:])
		default:
			body = []byte(data)
		}
		if err != nil {
			return err
		}
		if m == "" {
			m = http.MethodPost
		}
	}
	if m == "" {
		m = http.MethodGet
	}
	switch m {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead:
	default:
		return usagef("unsupported method %q", m)
	}
	h := http.Header{}
	for _, raw := range hdrs {
		k, v, ok := strings.Cut(raw, ":")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok || k == "" || strings.ContainsAny(k+v, "\r\n\x00") {
			return usagef("invalid header %q (want \"Name: value\")", raw)
		}
		if reservedHeaders[strings.ToLower(k)] {
			return usagef("header %s is set by tailvault and cannot be overridden", k)
		}
		h.Add(k, v)
	}
	if body != nil && h.Get("Content-Type") == "" {
		if t := bytes.TrimSpace(body); len(t) > 0 && (t[0] == '{' || t[0] == '[') {
			h.Set("Content-Type", "application/json")
		} else {
			h.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if reason != "" {
		if strings.ContainsAny(reason, "\r\n\x00") {
			return usagef("--reason must be a single line")
		}
		h.Set(contract.HeaderReason, reason)
	}
	c, err := e.NewAgentClient(*urlFlag)
	if err != nil {
		return err
	}
	rq := request{method: m, target: target, body: body, header: h, mode: authAgent}
	return c.retryAfterApproval(wait, *waitTimeout, func() error {
		return curlOnce(e, c, rq, include, fail, out)
	})
}

// curlOnce performs one brokered call and streams the answer.
func curlOnce(e *Env, c *Client, rq request, include, fail bool, outPath string) error {
	ctx := e.ctx()
	resp, err := c.do(ctx, rq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, perr := peekProblem(resp)
	if perr != nil {
		return perr
	}
	if e.JSON {
		return curlJSON(e, resp, body, fail)
	}
	w := e.Stdout
	if outPath != "" {
		f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return localf("open %s: %v", outPath, err)
		}
		defer f.Close()
		w = f
	}
	if include {
		fmt.Fprintf(w, "HTTP %d\n", resp.StatusCode)
		for k, vs := range resp.Header {
			for _, v := range vs {
				fmt.Fprintf(w, "%s: %s\n", k, v)
			}
		}
		fmt.Fprintln(w)
	}
	if _, err := copyCtx(ctx, w, body); err != nil {
		return localf("read response: %v", err)
	}
	return statusFail(resp.StatusCode, fail)
}

func statusFail(status int, fail bool) error {
	if fail && status >= 400 {
		return &ExitError{Code: ExitLocal, Msg: fmt.Sprintf("upstream returned HTTP %d", status), Silent: false}
	}
	return nil
}

func curlJSON(e *Env, resp *http.Response, body io.Reader, fail bool) error {
	b, err := io.ReadAll(io.LimitReader(body, maxJSONResponse+1))
	if err != nil {
		return localf("read response: %v", err)
	}
	if len(b) > maxJSONResponse {
		return localf("response too large for --json; use -o FILE")
	}
	res := CurlResult{Status: resp.StatusCode, Headers: map[string]string{}}
	for k, vs := range resp.Header {
		res.Headers[k] = strings.Join(vs, ", ")
	}
	if utf8.Valid(b) {
		res.Body = string(b)
	} else {
		res.BodyBase64 = base64.StdEncoding.EncodeToString(b)
	}
	if err := e.printJSON(res); err != nil {
		return err
	}
	return statusFail(resp.StatusCode, fail)
}

// peekProblem inspects the start of responses that may be Tailvault's own
// errors (a 202 pending shape, or an RFC 9457 document) and returns them as
// *contract.Problem. Everything else is the upstream's answer: the reader is
// the full, unbuffered-beyond-the-peek body.
func peekProblem(resp *http.Response) (io.Reader, error) {
	if resp.StatusCode != http.StatusAccepted && !(resp.StatusCode >= 400 && isProblemCT(resp.Header)) {
		return resp.Body, nil
	}
	const peek = 64 << 10
	buf, err := io.ReadAll(io.LimitReader(resp.Body, peek))
	if err != nil {
		return nil, localf("read response: %v", err)
	}
	if resp.StatusCode == http.StatusAccepted {
		if p := parsePending(buf); p != nil {
			return nil, p
		}
	} else if p, ok := tryParseProblem(resp.Header, buf); ok {
		if p.Status == 0 {
			p.Status = resp.StatusCode
		}
		return nil, p
	}
	return io.MultiReader(bytes.NewReader(buf), resp.Body), nil
}

func copyCtx(ctx context.Context, w io.Writer, r io.Reader) (int64, error) {
	return io.Copy(w, &ctxReader{ctx: ctx, r: r})
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
