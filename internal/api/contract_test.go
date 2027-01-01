// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"mime"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/authn/human"
	"github.com/ffl-labs/tailvault/internal/contract"
	"github.com/ffl-labs/tailvault/internal/fakes"
	"github.com/ffl-labs/tailvault/internal/transfer"
	"github.com/ffl-labs/tailvault/internal/unseal"
)

const humanNode = "100.64.0.20"

// call is one request of a scenario.
type call struct {
	method, target string
	body           any    // nil, []byte/string (sent as is) or JSON-encodable
	ctype          string // default application/json
	who            string // agent | op | opstale | anon | human
	addr           string // anon override
	expect         int    // exact status; 0 = any documented status
	// noReqCheck skips validating the request body against the spec (for
	// calls that are deliberately malformed).
	noReqCheck bool
	// noCond sends a policy write without the If-Match/If-None-Match the
	// runner otherwise adds (for the 428 case).
	noCond bool
	// headers are extra request headers (for example the enrollment proof).
	headers map[string]string
}

type scenario struct {
	env      func(t *testing.T) *env
	calls    func(t *testing.T, e *env, a *agent) []call
	negative string // "" | "malformed" | "all": derive invalid_request calls from the spec's request schema
}

// secretsScenarioEnv is the seeded env with the S26 secrets policy applied.
func secretsScenarioEnv(t *testing.T) *env { return newSecretsEnv(t, spo{}).env }

func seededAgentEnv(t *testing.T) *env {
	e := newEnv(t)
	e.seed()
	return e
}

func humanEnv(t *testing.T) *env {
	var code string
	e := newEnv(t, func(c *api.Config) {
		var err error
		if code, err = human.IssueSetupCode(context.Background(), c.Store); err != nil {
			t.Fatal(err)
		}
		c.Identity.(*fakes.IdentityResolver).Set(mustAddr(humanNode), contract.Caller{NodeID: "nH", NodeName: "laptop", Login: "me@example.com"})
		hum, err := human.New(human.Config{
			Store: c.Store, Identity: c.Identity, Operators: func() []string { return []string{"me@example.com"} },
			RPID: "tailvault.example.ts.net", RPName: "Tailvault", Origins: []string{"https://tailvault.example.ts.net:8443"},
		})
		if err != nil {
			t.Fatal(err)
		}
		c.Operators, c.PasskeyRoutes = hum, hum.Handler()
		c.PasskeyPatterns = append([]string{human.RouteRegisterBegin, human.RouteRegisterFinish, human.RouteLoginBegin, human.RouteLoginFinish,
			human.RouteStepUpBegin, human.RouteStepUpFinish, human.RouteLogout}, human.ManagementRoutes...)
	})
	e.setupCode = code
	return e
}

func systemEnv(t *testing.T) *env {
	return newEnv(t, func(c *api.Config) {
		c.System = unseal.New(unseal.Config{KeyService: fakes.NewKeyService(), Store: c.Store, Keyring: fakes.NewSealedKeyring(), Version: "test"})
	})
}

func jsonCall(method, target, who string, expect int, body any) call {
	return call{method: method, target: target, body: body, who: who, expect: expect}
}

func secretFixture(t *testing.T, e *env, path string) contract.Secret {
	rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": path, "kind": "generic", "value": "fixture-value"}), asOp("op-fresh"))
	if rec.Code != 201 {
		t.Fatalf("secret fixture: %d %s", rec.Code, rec.Body)
	}
	return decode[contract.Secret](t, rec)
}

func approvalFixture(t *testing.T, a *agent) string {
	rec := a.do("POST", "/v1/approvals", contract.ApprovalRequest{Service: "github", Method: "DELETE", Path: "/orgs/fixture", Reason: "fixture"})
	if rec.Code != 202 {
		t.Fatalf("approval fixture: %d %s", rec.Code, rec.Body)
	}
	return decode[contract.PendingApproval](t, rec).ApprovalID
}

func leaseFixture(t *testing.T, a *agent) contract.Lease {
	rec := a.do("POST", "/v1/leases", contract.LeaseRequest{Lease: "pg-analytics"})
	if rec.Code != 200 {
		t.Fatalf("lease fixture: %d %s", rec.Code, rec.Body)
	}
	return decode[contract.LeaseResponse](t, rec).Lease
}

var goodService = map[string]any{"upstream": "https://api.example.com", "inject": map[string]any{"header": "Authorization", "format": "Bearer {{secret}}"}, "secret": "github/pat"}

func scenarios() map[string]scenario {
	agentScen := func(f func(t *testing.T, e *env, a *agent) []call) scenario {
		return scenario{env: seededAgentEnv, calls: f}
	}
	m := map[string]scenario{
		"getLlmsTxt": agentScen(func(*testing.T, *env, *agent) []call {
			return []call{{method: "GET", target: "/llms.txt", who: "anon", expect: 200}}
		}),
		"getOpenAPI": agentScen(func(*testing.T, *env, *agent) []call {
			return []call{{method: "GET", target: "/openapi.json", who: "anon", expect: 200}}
		}),
		"getDownload": {env: downloadEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{
				{method: "GET", target: "/download/tailvault-linux-amd64", who: "anon", expect: 200},
				{method: "GET", target: "/download/SHA256SUMS", who: "anon", expect: 200},
				{method: "GET", target: "/download/tailvault-windows-arm64", who: "anon", expect: 404}, // not shipped
			}
		}},
		"getSystemStatus": {env: systemEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{{method: "GET", target: "/v1/system/status", who: "anon", expect: 200}}
		}},
		"unsealWithRecoveryKit": {env: systemEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{jsonCall("POST", "/v1/system/unseal", "anon", 0, map[string]any{"recovery_kit": "AGE-SECRET-KEY-1NOTAREALKIT"})}
		}},
		"whoami": agentScen(func(*testing.T, *env, *agent) []call {
			return []call{
				{method: "GET", target: "/v1/whoami", who: "agent", expect: 200},
				{method: "GET", target: "/v1/whoami", who: "op", expect: 200},
				{method: "GET", target: "/v1/whoami", who: "anon", addr: nodeNoEnroll, expect: 403}, // not_enrolled
				{method: "GET", target: "/v1/whoami", who: "anon", addr: nodeUserDev, expect: 403},  // not_agent_node
				{method: "GET", target: "/v1/whoami", who: "anon", expect: 401},                     // session_expired
			}
		}),
		"enroll": agentScen(func(t *testing.T, e *env, _ *agent) []call {
			pub, priv, _ := ed25519.GenerateKey(nil)
			ts := time.Now().Unix()
			fp := contract.KeyFingerprint(pub)
			good := contract.EnrollRequest{Profile: "builder", Name: "x", PublicKey: pub, TS: ts, Signature: ed25519.Sign(priv, contract.EnrollSigningString("builder", fp, ts))}
			return []call{
				{method: "POST", target: "/v1/enroll", body: good, who: "anon", addr: nodeOther, expect: 200},
				{method: "POST", target: "/v1/enroll", body: good, who: "anon", addr: nodeStranger, expect: 403},
			}
		}),
		"createSession": agentScen(func(t *testing.T, e *env, a *agent) []call {
			ts, n := time.Now().Unix(), nonce()
			good := contract.SessionRequest{KeyFP: a.fp(), TS: ts, Nonce: n, Signature: ed25519.Sign(a.priv, contract.SessionSigningString(a.fp(), ts, n))}
			other := e.newAgent(nodeBuilder)
			unknown := contract.SessionRequest{KeyFP: other.fp(), TS: ts, Nonce: n, Signature: ed25519.Sign(other.priv, contract.SessionSigningString(other.fp(), ts, n))}
			return []call{
				{method: "POST", target: "/v1/auth/session", body: good, who: "anon", addr: nodeBuilder, expect: 200},
				{method: "POST", target: "/v1/auth/session", body: unknown, who: "anon", addr: nodeBuilder, expect: 403}, // not_enrolled
			}
		}),
		"passkeyRegisterBegin": {env: humanEnv, calls: func(_ *testing.T, e *env, _ *agent) []call {
			return []call{
				jsonCall("POST", "/v1/auth/passkey/register/begin", "human", 403, map[string]any{"name": "yubikey"}), // no setup code
				jsonCall("POST", "/v1/auth/passkey/register/begin", "human", 200, map[string]any{"name": "yubikey", "setup_code": e.setupCode}),
			}
		}},
		"passkeyRegisterFinish": {env: humanEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{jsonCall("POST", "/v1/auth/passkey/register/finish", "human", 0, map[string]any{"challenge_id": "nope", "credential": map[string]any{}})}
		}},
		"passkeyLoginBegin": {env: humanEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{jsonCall("POST", "/v1/auth/passkey/login/begin", "human", 400, map[string]any{})} // setup incomplete
		}},
		"passkeyLoginFinish": {env: humanEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{jsonCall("POST", "/v1/auth/passkey/login/finish", "human", 0, map[string]any{"challenge_id": "nope", "credential": map[string]any{}})}
		}},
		"passkeyStepUpBegin": {env: humanEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{jsonCall("POST", "/v1/auth/passkey/stepup/begin", "human", 0, map[string]any{})}
		}},
		"passkeyStepUpFinish": {env: humanEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{jsonCall("POST", "/v1/auth/passkey/stepup/finish", "human", 0, map[string]any{"challenge_id": "nope", "credential": map[string]any{}})}
		}},
		"logout": {env: humanEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{{method: "POST", target: "/v1/auth/logout", who: "human", body: map[string]any{}, expect: 0}}
		}},
		"listOperatorPasskeys": {env: humanEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{{method: "GET", target: "/v1/operator/passkeys", who: "human", expect: 401}}
		}},
		"renameOperatorPasskey": {env: humanEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{jsonCall("PATCH", "/v1/operator/passkeys/pk_x", "human", 401, map[string]any{"name": "yubikey"})}
		}},
		"removeOperatorPasskey": {env: humanEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{{method: "DELETE", target: "/v1/operator/passkeys/pk_x", who: "human", expect: 401}}
		}},
		"signOutEverywhere": {env: humanEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{jsonCall("POST", "/v1/operator/sessions/revoke-others", "human", 401, map[string]any{})}
		}},
		"listOperatorAlerts": {env: humanEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{{method: "GET", target: "/v1/operator/alerts", who: "human", expect: 401}}
		}},
		"ackOperatorAlerts": {env: humanEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{jsonCall("POST", "/v1/operator/alerts/ack", "human", 401, map[string]any{"seq": 1})}
		}},
		"operatorRecovery": {env: humanEnv, calls: func(*testing.T, *env, *agent) []call {
			// humanEnv has no kit verifier: recovery is not enabled (not_granted).
			return []call{jsonCall("POST", "/v1/system/operator-recovery", "human", 403, map[string]any{"recovery_kit": "AGE-SECRET-KEY-1NOTAREALKIT"})}
		}},
		"listServices": agentScen(func(*testing.T, *env, *agent) []call {
			return []call{{method: "GET", target: "/v1/services", who: "agent", expect: 200}, {method: "GET", target: "/v1/services", who: "opstale", expect: 200}}
		}),
		"putService": {env: seededAgentEnv, negative: "all", calls: func(*testing.T, *env, *agent) []call {
			return []call{
				jsonCall("PUT", "/v1/services/example", "op", 200, goodService),
				jsonCall("PUT", "/v1/services/example", "opstale", 401, goodService), // step_up_required
				jsonCall("PUT", "/v1/services/github", "op", 400, goodService),       // shadows the policy
			}
		}},
		"deleteService": agentScen(func(t *testing.T, e *env, _ *agent) []call {
			if rec := e.do("PUT", "/v1/services/example", jsonBody(goodService), asOp("op-fresh")); rec.Code != 200 {
				t.Fatalf("service fixture: %d %s", rec.Code, rec.Body)
			}
			return []call{
				{method: "DELETE", target: "/v1/services/example", who: "op", expect: 204},
				{method: "DELETE", target: "/v1/services/example", who: "op", expect: 404},
			}
		}),
		"listSecrets": agentScen(func(*testing.T, *env, *agent) []call {
			return []call{{method: "GET", target: "/v1/secrets", who: "opstale", expect: 200}, {method: "GET", target: "/v1/secrets?prefix=github/", who: "opstale", expect: 200}}
		}),
		"listSecretUse": {env: seededAgentEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{{method: "GET", target: "/v1/secrets/use", who: "opstale", expect: 200}, {method: "GET", target: "/v1/secrets/use?idle_days=30", who: "opstale", expect: 200}, {method: "GET", target: "/v1/secrets/use", who: "anon", expect: 401}}
		}},
		"listSecretAliases": {env: seededAgentEnv, calls: func(*testing.T, *env, *agent) []call {
			return []call{{method: "GET", target: "/v1/secrets/aliases", who: "opstale", expect: 200}, {method: "GET", target: "/v1/secrets/aliases", who: "anon", expect: 401}}
		}},
		"moveSecrets": {env: seededAgentEnv, negative: "all", calls: func(t *testing.T, e *env, _ *agent) []call {
			moves := []map[string]string{{"from": "github/pat", "to": "apps/github/pat"}, {"from": "smtp/pass", "to": "mail/smtp/pass"}}
			rec := e.do("POST", "/v1/secrets/move?dry_run=true", jsonBody(map[string]any{"moves": moves}), asOp("op-fresh"))
			if rec.Code != 200 {
				t.Fatalf("fixture preview: %d %s", rec.Code, rec.Body)
			}
			digest := decode[struct {
				PlanDigest string `json:"plan_digest"`
			}](t, rec).PlanDigest
			apply := map[string]any{"moves": moves, "grace_days": 7, "plan_digest": digest}
			return []call{
				jsonCall("POST", "/v1/secrets/move?dry_run=true", "opstale", 200, map[string]any{"moves": moves}),
				jsonCall("POST", "/v1/secrets/move?dry_run=true", "op", 200, map[string]any{"moves": []map[string]string{{"from": "nothing/here", "to": "nothing/there"}}}), // ok:false, 200
				jsonCall("POST", "/v1/secrets/move", "opstale", 401, apply),
				{method: "POST", target: "/v1/secrets/move", who: "op", body: apply, noCond: true, expect: 428},
				jsonCall("POST", "/v1/secrets/move", "op", 400, map[string]any{"moves": moves}), // no plan_digest
				jsonCall("POST", "/v1/secrets/move", "op", 200, apply),
				jsonCall("POST", "/v1/secrets/move", "op", 409, apply), // the old paths are gone now
			}
		}},
		"createSecret": {env: seededAgentEnv, negative: "all", calls: func(*testing.T, *env, *agent) []call {
			return []call{
				jsonCall("POST", "/v1/secrets", "opstale", 201, map[string]any{"path": "contract/new", "kind": "api_key", "value": "v1", "metadata": map[string]any{"owner": "me"}}),
				jsonCall("POST", "/v1/secrets", "opstale", 400, map[string]any{"path": "contract/new", "kind": "api_key", "value": "dup"}),
			}
		}},
		"getSecret": agentScen(func(t *testing.T, e *env, _ *agent) []call {
			s := secretFixture(t, e, "contract/get")
			return []call{{method: "GET", target: "/v1/secrets/" + s.ID, who: "opstale", expect: 200}, {method: "GET", target: "/v1/secrets/sec_missing", who: "opstale", expect: 404}}
		}),
		"deleteSecret": agentScen(func(t *testing.T, e *env, _ *agent) []call {
			s := secretFixture(t, e, "contract/del")
			return []call{
				{method: "DELETE", target: "/v1/secrets/" + s.ID, who: "opstale", expect: 401},
				{method: "DELETE", target: "/v1/secrets/" + s.ID, who: "op", expect: 204},
				{method: "DELETE", target: "/v1/secrets/" + s.ID, who: "op", expect: 404},
			}
		}),
		"rewrapKeyd": agentScen(func(t *testing.T, e *env, _ *agent) []call {
			return []call{
				jsonCall("POST", "/v1/system/keyd-rewrap", "opstale", 401, map[string]any{}),
				// The contract env has no keyd re-wrap wired.
				jsonCall("POST", "/v1/system/keyd-rewrap", "op", 403, map[string]any{}),
			}
		}),
		"bulkDeleteSecrets": agentScen(func(t *testing.T, e *env, _ *agent) []call {
			a := secretFixture(t, e, "contract/bulk/a")
			secretFixture(t, e, "contract/bulk/b")
			return []call{
				jsonCall("POST", "/v1/secrets/delete?dry_run=true", "opstale", 200, map[string]any{"prefixes": []string{"contract/bulk/"}}),
				jsonCall("POST", "/v1/secrets/delete", "opstale", 401, map[string]any{"ids": []string{a.ID}}),
				jsonCall("POST", "/v1/secrets/delete", "op", 400, map[string]any{}),
				jsonCall("POST", "/v1/secrets/delete", "op", 400, map[string]any{"prefixes": []string{"contract/bulk"}}),
				jsonCall("POST", "/v1/secrets/delete", "op", 409, map[string]any{"ids": []string{a.ID, "sec_missing"}}),
				jsonCall("POST", "/v1/secrets/delete", "op", 200, map[string]any{"prefixes": []string{"contract/bulk/"}}),
				jsonCall("POST", "/v1/secrets/delete", "op", 409, map[string]any{"prefixes": []string{"contract/bulk/"}}),
			}
		}),
		"listTrash": agentScen(func(t *testing.T, e *env, _ *agent) []call {
			return []call{
				{method: "GET", target: "/v1/secrets/trash", who: "opstale", expect: 200},
				{method: "GET", target: "/v1/secrets/trash", who: "anon", expect: 401},
				{method: "GET", target: "/v1/secrets/trash", who: "agent", expect: 0}, // the trash is operator-only
			}
		}),
		"restoreTrash": agentScen(func(t *testing.T, e *env, _ *agent) []call {
			a := secretFixture(t, e, "contract/trash/a")
			if err := e.st.TrashSecret(context.Background(), a.ID, contract.TrashInfo{At: time.Now()}); err != nil {
				t.Fatal(err)
			}
			return []call{
				jsonCall("POST", "/v1/secrets/trash/restore?dry_run=true", "opstale", 200, map[string]any{"paths": []string{"contract/trash/a"}}),
				jsonCall("POST", "/v1/secrets/trash/restore?dry_run=true", "opstale", 200, map[string]any{"paths": []string{"contract/trash/missing"}}), // ok:false, 200
				jsonCall("POST", "/v1/secrets/trash/restore", "opstale", 401, map[string]any{"paths": []string{"contract/trash/a"}}),
				jsonCall("POST", "/v1/secrets/trash/restore", "op", 400, map[string]any{}),
				jsonCall("POST", "/v1/secrets/trash/restore", "op", 400, map[string]any{"paths": []string{"contract/trash/a"}}), // no plan_digest
				jsonCall("POST", "/v1/secrets/trash/restore", "op", 409, map[string]any{"paths": []string{"contract/trash/missing"}, "plan_digest": strings.Repeat("0", 64)}),
			}
		}),
		"destroyTrash": agentScen(func(t *testing.T, e *env, _ *agent) []call {
			a := secretFixture(t, e, "contract/trash/d")
			if err := e.st.TrashSecret(context.Background(), a.ID, contract.TrashInfo{At: time.Now()}); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256([]byte("tailvault.trash.destroy.v1\x00" + a.ID))
			digest := hex.EncodeToString(sum[:])
			return []call{
				jsonCall("POST", "/v1/secrets/trash/destroy?dry_run=true", "opstale", 200, map[string]any{"ids": []string{a.ID}}),
				jsonCall("POST", "/v1/secrets/trash/destroy", "opstale", 401, map[string]any{"ids": []string{a.ID}}),
				jsonCall("POST", "/v1/secrets/trash/destroy", "op", 400, map[string]any{}),
				jsonCall("POST", "/v1/secrets/trash/destroy", "op", 400, map[string]any{"prefixes": []string{"contract/trash"}}),
				jsonCall("POST", "/v1/secrets/trash/destroy", "op", 409, map[string]any{"ids": []string{a.ID, "sec_missing"}}),
				jsonCall("POST", "/v1/secrets/trash/destroy", "op", 400, map[string]any{"ids": []string{a.ID}}), // no plan_digest
				jsonCall("POST", "/v1/secrets/trash/destroy", "op", 409, map[string]any{"ids": []string{a.ID}, "plan_digest": strings.Repeat("0", 64)}),
				jsonCall("POST", "/v1/secrets/trash/destroy", "op", 200, map[string]any{"ids": []string{a.ID}, "plan_digest": digest}),
				jsonCall("POST", "/v1/secrets/trash/destroy", "op", 409, map[string]any{"ids": []string{a.ID}, "plan_digest": digest}),
			}
		}),
		"cleanupPolicy": agentScen(func(t *testing.T, e *env, _ *agent) []call {
			secretFixture(t, e, "contract/clean/a")
			body := map[string]any{"remove": []map[string]any{}}
			return []call{
				jsonCall("POST", "/v1/policy/cleanup?dry_run=true", "opstale", 200, map[string]any{}),
				jsonCall("POST", "/v1/policy/cleanup", "opstale", 401, body),
				{method: "POST", target: "/v1/policy/cleanup", who: "op", body: body, noCond: true, expect: 428},
			}
		}),
		"exportSecrets": {env: seededAgentEnv, negative: "all", calls: func(t *testing.T, e *env, _ *agent) []call {
			secretFixture(t, e, "contract/xf/a")
			secretFixture(t, e, "contract/xf/b")
			id, err := transfer.GenerateIdentity()
			if err != nil {
				t.Fatal(err)
			}
			to := id.Recipient().String()
			return []call{
				jsonCall("POST", "/v1/secrets/export?dry_run=true", "opstale", 200, map[string]any{"prefix": "contract/xf/"}),
				jsonCall("POST", "/v1/secrets/export?dry_run=true", "op", 200, map[string]any{"prefix": "contract/nothing/"}), // ok:false, 200
				jsonCall("POST", "/v1/secrets/export", "opstale", 401, map[string]any{"prefix": "contract/xf/", "recipient": to}),
				jsonCall("POST", "/v1/secrets/export", "op", 400, map[string]any{"prefix": "contract/xf", "recipient": to}),
				jsonCall("POST", "/v1/secrets/export", "op", 400, map[string]any{"prefix": "contract/xf/"}), // no recipient
				jsonCall("POST", "/v1/secrets/export", "op", 409, map[string]any{"prefix": "contract/nothing/", "recipient": to}),
				jsonCall("POST", "/v1/secrets/export", "op", 200, map[string]any{"prefix": "contract/xf/", "recipient": to}),
			}
		}},
		"importSecretBatch": {env: seededAgentEnv, negative: "all", calls: func(t *testing.T, e *env, _ *agent) []call {
			secretFixture(t, e, "contract/xf-dest/taken")
			tid, sum := strings.Repeat("ab", 16), strings.Repeat("cd", 32)
			plan := func(paths ...string) map[string]any {
				var items []map[string]any
				for _, p := range paths {
					items = append(items, map[string]any{"path": p, "kind": "generic"})
				}
				return map[string]any{"transfer_id": tid, "strip": "old/", "file_sha256": sum, "items": items}
			}
			apply := plan("old/x")
			apply["items"] = []map[string]any{{"path": "old/x", "kind": "generic", "value": "v"}}
			apply["plan_digest"] = strings.Repeat("0", 64)
			return []call{
				jsonCall("POST", "/v1/secrets/import-batch?dry_run=true", "opstale", 200, plan("old/x", "old/y")),
				jsonCall("POST", "/v1/secrets/import-batch?dry_run=true", "op", 200, plan("other/x")), // ok:false, 200
				jsonCall("POST", "/v1/secrets/import-batch", "opstale", 401, apply),
				jsonCall("POST", "/v1/secrets/import-batch", "op", 400, plan("old/x")), // no plan_digest
				jsonCall("POST", "/v1/secrets/import-batch", "op", 409, apply),         // stale digest
			}
		}},
		"rotateSecret": {env: seededAgentEnv, negative: "all", calls: func(t *testing.T, e *env, _ *agent) []call {
			s := secretFixture(t, e, "contract/rot")
			return []call{jsonCall("POST", "/v1/secrets/"+s.ID+"/versions", "op", 200, map[string]any{"value": "second"}),
				jsonCall("POST", "/v1/secrets/"+s.ID+"/versions", "opstale", 401, map[string]any{"value": "third"}), // step_up_required
				jsonCall("POST", "/v1/secrets/sec_missing/versions", "op", 404, map[string]any{"value": "second"})}
		}},
		"revealSecret": agentScen(func(t *testing.T, e *env, _ *agent) []call {
			s := secretFixture(t, e, "contract/rev")
			return []call{
				{method: "POST", target: "/v1/secrets/" + s.ID + "/reveal", who: "opstale", expect: 401},
				{method: "POST", target: "/v1/secrets/" + s.ID + "/reveal", who: "op", expect: 200},
			}
		}),
		"checkImport": agentScen(func(t *testing.T, e *env, _ *agent) []call {
			s := secretFixture(t, e, "contract/imp")
			fp := importFPForTest("contract/imp", "x")
			return []call{
				jsonCall("POST", "/v1/imports/check", "opstale", 401, map[string]any{"items": []map[string]any{{"path": s.Path, "fingerprint": fp}}}),
				jsonCall("POST", "/v1/imports/check", "op", 200, map[string]any{"items": []map[string]any{{"path": s.Path, "fingerprint": fp}, {"path": "contract/none", "fingerprint": fp}}}),
			}
		}),
		"recordImport": {env: seededAgentEnv, negative: "all", calls: func(*testing.T, *env, *agent) []call {
			return []call{
				jsonCall("POST", "/v1/imports/events", "opstale", 204, map[string]any{"format": "dotenv", "origin": "import:dotenv:.env", "counts": map[string]any{"create": 1},
					"items": []map[string]any{{"path": "a/b", "action": "create", "fingerprint": "0123456789ab"}}}),
				jsonCall("POST", "/v1/imports/events", "opstale", 400, map[string]any{"format": "dotenv", "origin": "o", "items": []map[string]any{{"path": "../x", "action": "create"}}}),
			}
		}},
		"listApprovals": agentScen(func(*testing.T, *env, *agent) []call {
			return []call{{method: "GET", target: "/v1/approvals", who: "agent", expect: 200}, {method: "GET", target: "/v1/approvals?status=pending&limit=5", who: "opstale", expect: 200},
				{method: "GET", target: "/v1/approvals?status=bogus", who: "agent", expect: 400}}
		}),
		"requestApproval": {env: seededAgentEnv, negative: "all", calls: func(*testing.T, *env, *agent) []call {
			return []call{
				jsonCall("POST", "/v1/approvals", "agent", 202, contract.ApprovalRequest{Service: "github", Method: "DELETE", Path: "/orgs/x", Reason: "need it"}),
				jsonCall("POST", "/v1/approvals", "agent", 404, contract.ApprovalRequest{Service: "nosuch", Method: "GET", Path: "/x", Reason: "r"}),
			}
		}},
		"getApproval": agentScen(func(t *testing.T, e *env, a *agent) []call {
			id := approvalFixture(t, a)
			return []call{{method: "GET", target: "/v1/approvals/" + id, who: "agent", expect: 200}, {method: "GET", target: "/v1/approvals/" + id, who: "opstale", expect: 200},
				{method: "GET", target: "/v1/approvals/apr_missing", who: "agent", expect: 404}}
		}),
		"decideApproval": {env: seededAgentEnv, negative: "malformed", calls: func(t *testing.T, e *env, a *agent) []call {
			id := approvalFixture(t, a)
			dec := contract.ApprovalDecision{Verdict: contract.VerdictApprove, Scope: contract.Scope{Mode: contract.ScopeOnce}}
			return []call{
				jsonCall("POST", "/v1/approvals/"+id+"/decide", "opstale", 401, dec), // step_up_required
				jsonCall("POST", "/v1/approvals/"+id+"/decide", "op", 204, dec),
				jsonCall("POST", "/v1/approvals/apr_missing/decide", "op", 404, dec),
			}
		}},
		"listLeases": agentScen(func(t *testing.T, e *env, a *agent) []call {
			leaseFixture(t, a)
			return []call{{method: "GET", target: "/v1/leases", who: "agent", expect: 200}, {method: "GET", target: "/v1/leases?status=active", who: "op", expect: 200}}
		}),
		"createLease": {env: seededAgentEnv, negative: "all", calls: func(*testing.T, *env, *agent) []call {
			return []call{
				jsonCall("POST", "/v1/leases", "agent", 200, contract.LeaseRequest{Lease: "pg-analytics", Reason: "report"}),
				jsonCall("POST", "/v1/leases", "agent", 200, contract.LeaseRequest{Lease: "pg-analytics", Deliver: "material"}),
				jsonCall("POST", "/v1/leases", "agent", 202, contract.LeaseRequest{Lease: "pg-approve", Reason: "incident"}),
				jsonCall("POST", "/v1/leases", "agent", 403, contract.LeaseRequest{Lease: "nosuch"}),
			}
		}},
		"revokeLease": agentScen(func(t *testing.T, e *env, a *agent) []call {
			l := leaseFixture(t, a)
			return []call{{method: "DELETE", target: "/v1/leases/" + l.ID, who: "agent", expect: 204}, {method: "DELETE", target: "/v1/leases/" + l.ID, who: "agent", expect: 204},
				{method: "DELETE", target: "/v1/leases/lse_missing", who: "agent", expect: 404}}
		}),
		"listAgents": agentScen(func(*testing.T, *env, *agent) []call {
			return []call{{method: "GET", target: "/v1/agents", who: "opstale", expect: 200}, {method: "GET", target: "/v1/agents?status=active", who: "opstale", expect: 200}}
		}),
		"approveAgent": agentScen(func(t *testing.T, e *env, _ *agent) []call {
			p := e.bootstrapNoApprove(nodeOther, "builder")
			return []call{{method: "POST", target: "/v1/agents/" + p.id + "/approve", who: "opstale", expect: 401},
				{method: "POST", target: "/v1/agents/" + p.id + "/approve", who: "op", expect: 204},
				{method: "POST", target: "/v1/agents/agt_missing/approve", who: "op", expect: 404}}
		}),
		"revokeAgent": agentScen(func(t *testing.T, e *env, a *agent) []call {
			return []call{{method: "POST", target: "/v1/agents/" + a.id + "/revoke", who: "opstale", expect: 204},
				{method: "POST", target: "/v1/agents/agt_missing/revoke", who: "opstale", expect: 404}}
		}),
		"getPolicy": agentScen(func(*testing.T, *env, *agent) []call {
			return []call{{method: "GET", target: "/v1/policy", who: "opstale", expect: 200}}
		}),
		"applyPolicy": agentScen(func(*testing.T, *env, *agent) []call {
			wider := strings.Replace(testPolicy, `paths: ["/repos/acme/**", "/boom", "/blocked"]`, `paths: ["/**"]`, 1)
			return []call{
				{method: "PUT", target: "/v1/policy?dry_run=true", who: "opstale", body: wider, ctype: "application/yaml", expect: 200},
				{method: "PUT", target: "/v1/policy", who: "opstale", body: wider, ctype: "application/yaml", expect: 401},
				{method: "PUT", target: "/v1/policy", who: "op", body: "version: 1\nprofiles: {}\n", ctype: "application/yaml", noCond: true, expect: 428},
				{method: "PUT", target: "/v1/policy", who: "op", body: wider, ctype: "application/yaml", expect: 200},
				{method: "PUT", target: "/v1/policy", who: "op", body: "version: 1\nprofiles: {x: {bogus: 1}}\n", ctype: "application/yaml", expect: 400},
			}
		}),
		"listPolicyProfiles":   {env: seededAgentEnv, calls: policyScenListProfiles},
		"createPolicyProfile":  {env: seededAgentEnv, negative: "all", calls: policyScenCreateProfile},
		"getPolicyProfile":     {env: seededAgentEnv, calls: policyScenGetProfile},
		"updatePolicyProfile":  {env: seededAgentEnv, negative: "malformed", calls: policyScenUpdateProfile},
		"deletePolicyProfile":  {env: seededAgentEnv, calls: policyScenDeleteProfile},
		"listPolicyServices":   {env: seededAgentEnv, calls: policyScenListServices},
		"createPolicyService":  {env: seededAgentEnv, negative: "all", calls: policyScenCreateService},
		"getPolicyService":     {env: seededAgentEnv, calls: policyScenGetService},
		"updatePolicyService":  {env: seededAgentEnv, negative: "malformed", calls: policyScenUpdateService},
		"deletePolicyService":  {env: seededAgentEnv, calls: policyScenDeleteService},
		"getPolicyLinkTargets": {env: seededAgentEnv, calls: policyScenLinkTargets},
		"diffPolicy": agentScen(func(*testing.T, *env, *agent) []call {
			return []call{{method: "POST", target: "/v1/policy/diff", who: "opstale", body: testPolicy, ctype: "application/yaml", expect: 200},
				{method: "POST", target: "/v1/policy/diff", who: "opstale", body: "not: [valid", ctype: "application/yaml", expect: 400}}
		}),
		"listAudit": agentScen(func(*testing.T, *env, *agent) []call {
			return []call{{method: "GET", target: "/v1/audit?limit=10", who: "opstale", expect: 200},
				{method: "GET", target: "/v1/audit?format=jsonl&limit=10", who: "opstale", expect: 401},
				{method: "GET", target: "/v1/audit?format=jsonl&limit=10", who: "op", expect: 200},
				{method: "GET", target: "/v1/audit?limit=0", who: "opstale", expect: 400}}
		}),
		"listAgentSecrets": {env: secretsScenarioEnv, calls: func(t *testing.T, e *env, a *agent) []call {
			a.do("POST", "/v1/agent/secrets", map[string]any{"path": "agents/builder/listed", "kind": "api_key", "generate": map[string]any{}, "reason": "r"})
			return []call{{method: "GET", target: "/v1/agent/secrets", who: "agent", expect: 200}, {method: "GET", target: "/v1/agent/secrets", who: "anon", expect: 401}}
		}},
		"createAgentSecret": {env: secretsScenarioEnv, negative: "all", calls: func(*testing.T, *env, *agent) []call {
			good := map[string]any{"path": "agents/builder/contract-new", "kind": "api_key", "generate": map[string]any{"length": 24}, "reason": "contract"}
			return []call{
				jsonCall("POST", "/v1/agent/secrets", "agent", 201, good),
				jsonCall("POST", "/v1/agent/secrets", "agent", 409, good), // conflict
				jsonCall("POST", "/v1/agent/secrets", "agent", 403, map[string]any{"path": "apps/elsewhere", "kind": "api_key", "value": "v", "reason": "r"}),
				jsonCall("POST", "/v1/agent/secrets", "agent", 400, map[string]any{"path": "agents/builder/x", "kind": "api_key", "reason": "r"}),
			}
		}},
		"rotateAgentSecret": {env: secretsScenarioEnv, negative: "all", calls: func(t *testing.T, e *env, _ *agent) []call {
			secretFixture(t, e, "apps/contract-rot")
			body := map[string]any{"value": "rotated", "reason": "contract"}
			return []call{
				jsonCall("POST", "/v1/agent/secrets/apps%2Fcontract-rot/versions", "agent", 202, body),
				jsonCall("POST", "/v1/agent/secrets/apps%2Fcontract-rot/versions", "agent", 409, body), // pending
				jsonCall("POST", "/v1/agent/secrets/apps%2Fnone/versions", "agent", 404, body),
				jsonCall("POST", "/v1/agent/secrets/smtp%2Fpass/versions", "agent", 403, body),
			}
		}},
		"getAgentSecretEnv": {env: secretsScenarioEnv, negative: "all", calls: func(t *testing.T, e *env, a *agent) []call {
			if rec := a.do("POST", "/v1/agent/secrets", map[string]any{"path": "agents/builder/env-key", "kind": "api_key", "generate": map[string]any{}, "reason": "r"}); rec.Code != 201 {
				t.Fatalf("fixture: %d %s", rec.Code, rec.Body)
			}
			return []call{
				jsonCall("POST", "/v1/agent/secret-env", "agent", 200, contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "agents/builder/env-key", Env: "KEY"}}, Reason: "run"}),
				jsonCall("POST", "/v1/agent/secret-env", "agent", 404, contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "agents/builder/none", Env: "KEY"}}}),
				jsonCall("POST", "/v1/agent/secret-env", "agent", 403, contract.SecretEnvRequest{Items: []contract.SecretEnvItem{{Path: "smtp/pass", Env: "KEY"}}}),
			}
		}},
		"listSecretVersions": {env: secretsScenarioEnv, calls: func(t *testing.T, e *env, _ *agent) []call {
			s := secretFixture(t, e, "contract/versions")
			return []call{{method: "GET", target: "/v1/secrets/" + s.ID + "/versions", who: "opstale", expect: 200}, {method: "GET", target: "/v1/secrets/sec_missing/versions", who: "opstale", expect: 404}}
		}},
		"rollbackSecret": {env: secretsScenarioEnv, negative: "all", calls: func(t *testing.T, e *env, _ *agent) []call {
			s := secretFixture(t, e, "contract/rollback")
			if rec := e.do("POST", "/v1/secrets/"+s.ID+"/versions", jsonBody(map[string]any{"value": "second"}), asOp("op-fresh")); rec.Code != 200 {
				t.Fatalf("fixture: %d %s", rec.Code, rec.Body)
			}
			return []call{
				jsonCall("POST", "/v1/secrets/"+s.ID+"/rollback", "opstale", 401, map[string]any{"version": 1}),
				jsonCall("POST", "/v1/secrets/"+s.ID+"/rollback", "op", 200, map[string]any{"version": 1}),
				jsonCall("POST", "/v1/secrets/"+s.ID+"/rollback", "op", 400, map[string]any{"version": 1}), // already current
				jsonCall("POST", "/v1/secrets/"+s.ID+"/rollback", "op", 404, map[string]any{"version": 9}),
			}
		}},
		"verifyAudit": agentScen(func(*testing.T, *env, *agent) []call {
			return []call{{method: "POST", target: "/v1/audit/verify", who: "opstale", expect: 200}}
		}),
	}
	maps.Copy(m, enrollmentScenarios())
	maps.Copy(m, accessScenarios())
	maps.Copy(m, accessChangeScenarios())
	maps.Copy(m, requestScenarios())
	maps.Copy(m, updateScenarios())
	return m
}

// outOfScope are the operations served by other listeners/slices.
func outOfScope(op opInfo) bool {
	return slices.Contains(op.tags, "keyd") || slices.Contains(op.tags, "broker") || slices.Contains(op.tags, "mcp")
}

// TestContractGeneratedFromOpenAPI walks api/openapi.yaml: every in-scope
// operation must have a scenario, every response of every scenario must use a
// documented status, media type and schema, request bodies must satisfy the
// documented request schema, and for operations with a JSON request body the
// invalid-request calls are DERIVED from that schema (malformed JSON, each
// required property removed, unknown properties) and must produce the
// documented invalid_request problem.
func TestContractGeneratedFromOpenAPI(t *testing.T) {
	sp := loadSpec(t)
	sc := scenarios()
	ops := allOps(sp)
	covered := map[string]bool{}
	for _, op := range ops {
		if outOfScope(op) {
			continue
		}
		op := op
		covered[op.id] = true
		s, ok := sc[op.id]
		if !ok {
			t.Errorf("operation %s %s (%s) has no contract scenario: add one", strings.ToUpper(op.method), op.path, op.id)
			continue
		}
		t.Run(op.id, func(t *testing.T) {
			e := s.env(t)
			var a *agent
			if e.policyLoaded() {
				a = e.bootstrap(nodeBuilder, "builder")
			}
			calls := s.calls(t, e, a)
			calls = append(calls, deriveNegatives(t, sp, op, s.negative, calls)...)
			if len(calls) == 0 {
				t.Fatal("scenario has no calls")
			}
			for i, c := range calls {
				runCall(t, sp, e, a, op, c, i)
			}
		})
	}
	for id := range sc {
		if !covered[id] {
			t.Errorf("scenario %q does not match an in-scope operation in api/openapi.yaml", id)
		}
	}
}

func (e *env) policyLoaded() bool { return len(e.engine.Current().Profiles) > 0 }

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func runCall(t *testing.T, sp *spec, e *env, a *agent, op opInfo, c call, idx int) {
	t.Helper()
	pathOnly, _, _ := strings.Cut(c.target, "?")
	if !strings.EqualFold(c.method, op.method) || !templateRE(op.path).MatchString(pathOnly) {
		t.Fatalf("call %d (%s %s) does not match operation %s %s", idx, c.method, c.target, op.method, op.path)
	}
	var raw []byte
	switch b := c.body.(type) {
	case nil:
	case []byte:
		raw = b
	case string:
		raw = []byte(b)
	default:
		raw, _ = json.Marshal(b)
	}
	var opts []reqOpt
	switch c.who {
	case "agent":
		opts = a.sign(strings.ToUpper(c.method), c.target, raw)
	case "op":
		opts = []reqOpt{asOp("op-fresh")}
	case "opstale":
		opts = []reqOpt{asOp("op-stale")}
	case "human":
		opts = []reqOpt{from(humanNode)}
	case "anon":
		if c.addr != "" {
			opts = []reqOpt{from(c.addr)}
		} else {
			opts = []reqOpt{from(nodeStranger)}
		}
	default:
		t.Fatalf("call %d: unknown who %q", idx, c.who)
	}
	for k, v := range c.headers {
		opts = append(opts, withHeader(k, v))
	}
	if needsPolicyCond(c) {
		opts = append(opts, e.cond())
	}
	ct := c.ctype
	if ct == "" && raw != nil {
		ct = "application/json"
	}
	if ct != "" {
		opts = append(opts, withHeader("Content-Type", ct))
	}
	var rd io.Reader
	if raw != nil {
		rd = bytes.NewReader(raw)
	}
	rec := e.do(strings.ToUpper(c.method), c.target, rd, opts...)
	desc := strings.ToUpper(c.method) + " " + c.target + " as " + c.who

	if c.expect != 0 && rec.Code != c.expect {
		t.Fatalf("call %d %s: status %d, want %d; body %s", idx, desc, rec.Code, c.expect, rec.Body)
	}
	key, ok := sp.responseKey(op.path, op.method, rec.Code)
	if !ok {
		t.Fatalf("call %d %s: status %d is not documented for %s", idx, desc, rec.Code, op.id)
	}
	mt, ok := sp.mediaOK(op.path, op.method, key, rec)
	isProblem := strings.HasPrefix(rec.Header().Get("Content-Type"), contract.ProblemContentType)
	if !ok && !(isProblem && key == "default") {
		t.Fatalf("call %d %s: content type %q not documented for status %d", idx, desc, mt, rec.Code)
	}
	if isProblem {
		checkProblem(t, rec)
	} else {
		switch mt {
		case "application/json":
			if err := sp.validate(t, rec.Body.Bytes(), "paths", op.path, op.method, "responses", key, "content", mt, "schema"); err != nil {
				t.Errorf("call %d %s: response violates schema: %v\n%s", idx, desc, err, rec.Body)
			}
		case "application/x-ndjson":
			lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
			if len(lines) == 0 || lines[0] == "" {
				t.Errorf("call %d %s: empty ndjson", idx, desc)
			}
			for _, l := range lines {
				if err := sp.validate(t, []byte(l), "paths", op.path, op.method, "responses", key, "content", mt, "schema"); err != nil {
					t.Errorf("call %d %s: ndjson line violates schema: %v\n%s", idx, desc, err, l)
				}
			}
		case "text/plain", "application/yaml":
			if rec.Body.Len() == 0 {
				t.Errorf("call %d %s: empty %s body", idx, desc, mt)
			}
		}
	}
	// A request the scenario expects to succeed must satisfy the documented
	// request schema: the spec and the handler may not drift apart.
	if !c.noReqCheck && c.expect >= 200 && c.expect < 300 && raw != nil && strings.HasPrefix(ct, "application/json") {
		if err := sp.validate(t, raw, requestSchemaKeys(sp, op)...); err != nil {
			t.Errorf("call %d %s: valid request violates the documented request schema: %v", idx, desc, err)
		}
	}
	// Success responses must also carry the headers the contract promises.
	if rec.Code == 202 {
		if _, _, err := mime.ParseMediaType(rec.Header().Get("Content-Type")); err != nil {
			t.Errorf("call %d: 202 content type", idx)
		}
	}
}

func requestSchemaKeys(sp *spec, op opInfo) []string {
	rb, _ := sp.at("paths", op.path, op.method, "requestBody", "content", "application/json").(map[string]any)
	if rb == nil {
		return []string{"components", "schemas", "__missing__"}
	}
	return []string{"paths", op.path, op.method, "requestBody", "content", "application/json", "schema"}
}

// resolveSchema follows a $ref to its target object.
func (sp *spec) resolveSchema(s map[string]any) map[string]any {
	for {
		ref, ok := s["$ref"].(string)
		if !ok {
			return s
		}
		keys := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
		next, _ := sp.at(keys...).(map[string]any)
		if next == nil {
			return s
		}
		s = next
	}
}

// deriveNegatives builds invalid_request calls from the operation's JSON
// request schema, based on its first successful call.
func deriveNegatives(t *testing.T, sp *spec, op opInfo, mode string, calls []call) []call {
	if mode == "" {
		return nil
	}
	schema, _ := sp.at("paths", op.path, op.method, "requestBody", "content", "application/json", "schema").(map[string]any)
	if schema == nil {
		t.Fatalf("%s: negative generation needs a JSON request schema", op.id)
	}
	schema = sp.resolveSchema(schema)
	var base *call
	for i := range calls {
		if calls[i].expect >= 200 && calls[i].expect < 300 && calls[i].body != nil {
			base = &calls[i]
			break
		}
	}
	if base == nil {
		t.Fatalf("%s: no successful call to derive negatives from", op.id)
	}
	var out []call
	neg := *base
	neg.expect, neg.noReqCheck = 400, true
	bad := neg
	bad.body = `{"this is": not json`
	out = append(out, bad)
	bad2 := neg
	bad2.body = `{} {}`
	out = append(out, bad2)
	if mode != "all" {
		return out
	}
	var m map[string]any
	b, _ := json.Marshal(base.body)
	_ = json.Unmarshal(b, &m)
	if req, ok := schema["required"].([]any); ok {
		for _, r := range req {
			name := r.(string)
			cp := map[string]any{}
			for k, v := range m {
				if k != name {
					cp[k] = v
				}
			}
			c := neg
			c.body = cp
			out = append(out, c)
		}
	}
	if ap, ok := schema["additionalProperties"].(bool); ok && !ap {
		cp := map[string]any{"definitely_not_in_the_schema": 1}
		for k, v := range m {
			cp[k] = v
		}
		c := neg
		c.body = cp
		out = append(out, c)
	}
	// wrong type for each declared string property
	if props, ok := schema["properties"].(map[string]any); ok {
		for name, p := range props {
			pm := sp.resolveSchema(p.(map[string]any))
			if pm["type"] == "string" {
				cp := map[string]any{}
				for k, v := range m {
					cp[k] = v
				}
				cp[name] = 12345
				c := neg
				c.body = cp
				out = append(out, c)
			}
		}
	}
	return out
}

// needsPolicyCond reports whether the runner adds the policy-write
// precondition: an operator's real (non-dry-run) write to the policy document
// or its structured profile/service routes.
func needsPolicyCond(c call) bool {
	m := strings.ToUpper(c.method)
	if c.who != "op" || c.noCond || m == "GET" || strings.Contains(c.target, "dry_run") {
		return false
	}
	p := c.target
	return p == "/v1/policy" || p == "/v1/secrets/move" || strings.HasPrefix(p, "/v1/policy/profiles") || strings.HasPrefix(p, "/v1/policy/services")
}
