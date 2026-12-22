// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package mcp

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// Agent secret writes over MCP (S26). Write-only: no tool returns a value.

func (s *session) registerSecretTools(srv *mcp.Server) {
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolp(false)}
	mcp.AddTool(srv, &mcp.Tool{
		Name: "create_secret",
		Description: "Create a NEW secret in a namespace your policy allows (see whoami: secrets.create). Write-only: no tool ever returns a secret value. " +
			"PREFER generate={length,charset}: the vault creates the value itself and it never enters your context. " +
			"If you pass `value`, it travels through MCP and WILL appear in the model context and transcript; to avoid that, pipe it with the CLI instead: `<command> | tailvault secret create PATH --from-stdin`. " +
			"Returns metadata (id, path, version, status, fingerprint). Status pending_approval means a human must activate it. Use it later via http_request (service) or `tailvault run --secret PATH=ENV -- cmd`.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: boolp(false), OpenWorldHint: boolp(false)},
	}, s.createSecret)
	mcp.AddTool(srv, &mcp.Tool{
		Name: "rotate_secret",
		Description: "Write a NEW VERSION of an existing secret your policy lets you rotate (whoami: secrets.rotate). Write-only: the value is never returned. " +
			"PREFER generate={length,charset} so the new value never enters your context; a `value` sent through MCP WILL appear in the model context (use `tailvault secret rotate PATH --from-stdin` to pipe it instead). " +
			"Rotation may need human approval (status pending_approval); the old version stays available for rollback by the operator.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: boolp(true), OpenWorldHint: boolp(false)},
	}, s.rotateSecret)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_my_secrets",
		Description: "List the secrets you have written or may rotate or use (the MCP equivalent of `tailvault secret ls`): path, kind, versions, fingerprint, can_rotate, can_use, whether each use needs human approval, pending approvals. Metadata only; values are never returned. To use one in a command, hand the user's shell `tailvault run --secret PATH -- COMMAND` (never over MCP).",
		Annotations: ro,
	}, s.listMySecrets)
}

type generateIn struct {
	Length  int    `json:"length,omitempty" jsonschema:"generated value length (16..1024, default 32)"`
	Charset string `json:"charset,omitempty" jsonschema:"alnum (default), hex, base64url or ascii"`
}

type writeSecretIn struct {
	Path     string         `json:"path" jsonschema:"secret path, e.g. agents/<you>/db-password"`
	Kind     string         `json:"kind,omitempty" jsonschema:"secret kind (default api_key)"`
	Generate *generateIn    `json:"generate,omitempty" jsonschema:"PREFERRED: have the vault generate the value so it never enters your context"`
	Value    string         `json:"value,omitempty" jsonschema:"literal value; it will appear in model context. Prefer generate or the CLI --from-stdin pipe"`
	Reason   string         `json:"reason" jsonschema:"why this secret is being written (audited; shown to approvers)"`
	Metadata map[string]any `json:"metadata,omitempty" jsonschema:"free-form non-secret metadata"`
}

func (in writeSecretIn) request() contract.SecretWriteRequest {
	req := contract.SecretWriteRequest{Path: in.Path, Kind: contract.SecretKind(in.Kind), Value: in.Value, Reason: in.Reason, Metadata: in.Metadata}
	if in.Generate != nil {
		req.Generate = &contract.GenerateSpec{Length: in.Generate.Length, Charset: in.Generate.Charset}
	}
	return req
}

func (s *session) writeSecret(ctx context.Context, target string, req contract.SecretWriteRequest) (*mcp.CallToolResult, any, error) {
	_, b, err := s.callAPI(ctx, http.MethodPost, target, req)
	if err != nil {
		return failResult(err)
	}
	resp, err := decodeAs[contract.SecretWriteResponse](b)
	if err != nil {
		return failResult(err)
	}
	return okResult(resp)
}

func (s *session) createSecret(ctx context.Context, _ *mcp.CallToolRequest, in writeSecretIn) (*mcp.CallToolResult, any, error) {
	return s.writeSecret(ctx, "/v1/agent/secrets", in.request())
}

func (s *session) rotateSecret(ctx context.Context, _ *mcp.CallToolRequest, in writeSecretIn) (*mcp.CallToolResult, any, error) {
	if in.Path == "" || strings.Contains(in.Path, "..") {
		return failResult(contract.NewProblem(contract.CodeInvalidRequest, "path is malformed"))
	}
	req := in.request()
	req.Path = ""
	return s.writeSecret(ctx, "/v1/agent/secrets/"+escapeSecretPath(in.Path)+"/versions", req)
}

func escapeSecretPath(p string) string {
	parts := strings.Split(p, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

func (s *session) listMySecrets(ctx context.Context, _ *mcp.CallToolRequest, _ none) (*mcp.CallToolResult, any, error) {
	_, b, err := s.callAPI(ctx, http.MethodGet, "/v1/agent/secrets", nil)
	if err != nil {
		return failResult(err)
	}
	out, err := decodeAs[[]contract.AgentSecret](b)
	if err != nil {
		return failResult(err)
	}
	if out == nil {
		out = []contract.AgentSecret{}
	}
	return okResult(map[string]any{"secrets": out})
}
