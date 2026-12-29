// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Client is the vault server's view of keyd; it implements
// contract.KeyService. Transport failures and 5xx answers surface as the
// `sealed` problem ("keyd unreachable"), because without keyd the vault
// cannot unseal. Problems keyd itself returns (not_granted, rate_limited,
// invalid_request) pass through unchanged.
type Client struct {
	base  string
	hc    *http.Client
	peers peerNotes

	pmu      sync.Mutex
	peerVer  string // keyd's version from the last successful /v1/health
	peerSeen bool
}

// PeerVersion returns keyd's reported version from the last successful
// health check ("" when it reports none) and whether a check has succeeded.
func (c *Client) PeerVersion() (string, bool) {
	c.pmu.Lock()
	defer c.pmu.Unlock()
	return c.peerVer, c.peerSeen
}

var _ contract.KeyService = (*Client)(nil)

// NewClient returns a client for the keyd at baseURL (e.g.
// https://tailvault-keyd.example.ts.net:8443). hc may be nil.
func NewClient(baseURL string, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	return &Client{base: strings.TrimRight(baseURL, "/"), hc: hc}
}

func unreachable(detail string) error {
	return contract.NewProblem(contract.CodeSealed, "keyd unreachable: "+detail)
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		defer clear(b) // the request carries the MK on Wrap
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set(VersionHeader, LocalVersion)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return unreachable("request failed")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	defer clear(raw) // CRYPTO-7: an unwrap response holds the MK in base64
	if err != nil {
		return unreachable("read failed")
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if out == nil || resp.StatusCode == http.StatusNoContent {
			return nil
		}
		if err := json.Unmarshal(raw, out); err != nil {
			return unreachable("malformed response")
		}
		return nil
	}
	var p contract.Problem
	if json.Unmarshal(raw, &p) == nil && p.Code.Valid() && resp.StatusCode < 500 {
		if p.Status == 0 {
			p.Status = resp.StatusCode
		}
		return &p
	}
	return unreachable("status " + http.StatusText(resp.StatusCode))
}

func (c *Client) Wrap(ctx context.Context, pt []byte) ([]byte, error) {
	var out blob
	if err := c.do(ctx, http.MethodPost, "/v1/wrap", blob{Data: pt}, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

func (c *Client) Unwrap(ctx context.Context, ct []byte) ([]byte, error) {
	var out blob
	if err := c.do(ctx, http.MethodPost, "/v1/unwrap", blob{Data: ct}, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

// IsLegacyWrap reports whether blob is a v1 keyd blob (not bound to the
// wrapping node, CRYPTO-6). The vault re-wraps such a blob after unsealing.
func (c *Client) IsLegacyWrap(blob []byte) bool {
	return len(blob) > 0 && blob[0] == legacyWrapVersion
}

func (c *Client) Checkpoint(ctx context.Context, cp contract.Checkpoint) error {
	return c.do(ctx, http.MethodPost, "/v1/checkpoint", cp, nil)
}

// LatestCheckpoint reads keyd's witnessed head. It returns an error matching
// contract.ErrNotFound when nothing has been witnessed yet.
func (c *Client) LatestCheckpoint(ctx context.Context) (contract.Checkpoint, error) {
	var cp contract.Checkpoint
	if err := c.do(ctx, http.MethodGet, "/v1/checkpoints/latest", nil, &cp); err != nil {
		var p *contract.Problem
		if errors.As(err, &p) && p.Code == contract.CodeNotFound {
			return contract.Checkpoint{}, contract.ErrNotFound
		}
		return contract.Checkpoint{}, err
	}
	return cp, nil
}

// RegisterAuditKey pins the audit public key in keyd.
func (c *Client) RegisterAuditKey(ctx context.Context, pub []byte) error {
	return c.do(ctx, http.MethodPost, "/v1/audit-key", auditKeyReq{PublicKey: pub}, nil)
}

// RotateAuditKey asks keyd to move its audit-key pin along a signed MK-rotation transition.
func (c *Client) RotateAuditKey(ctx context.Context, rec contract.AuditKeyTransition) error {
	return c.do(ctx, http.MethodPost, "/v1/audit-key/rotate", rec, nil)
}

// RebaseCheckpoint asks keyd to move its witnessed head (accepted rollback).
func (c *Client) RebaseCheckpoint(ctx context.Context, rec contract.RebaseRecord) error {
	return c.do(ctx, http.MethodPost, "/v1/checkpoints/rebase", rec, nil)
}

func (c *Client) Health(ctx context.Context) error {
	_, err := c.Info(ctx)
	return err
}

// Info is Health plus the seal type and mode keyd reports. Older keyd builds
// omit the fields; the result is then zero.
func (c *Client) Info(ctx context.Context) (contract.KeydInfo, error) {
	var out healthBody
	if err := c.do(ctx, http.MethodGet, "/v1/health", nil, &out); err != nil {
		return contract.KeydInfo{}, err
	}
	if !out.OK {
		return contract.KeydInfo{}, errors.New("keyd: unhealthy")
	}
	c.pmu.Lock()
	c.peerVer, c.peerSeen = out.Version, true
	c.pmu.Unlock()
	if c.peers.first(out.Version) {
		if msg := SkewMessage(CheckSkew(LocalVersion, out.Version), LocalVersion, out.Version); msg != "" {
			slog.Warn(msg)
		}
	}
	return contract.KeydInfo{Seal: out.Seal, Mode: out.Mode}, nil
}
