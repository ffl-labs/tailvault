// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"crypto/sha256"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// STORE-4: operator create and operator rotate seal under AAD v2 (these are the
// rows a DB writer would relabel into an agent's operator_paths), and
// relabelling their path or origin makes them fail to open.
func TestOperatorCreateAndRotateSealAADv2(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	rec := e.do("POST", "/v1/secrets", jsonBody(map[string]any{"path": "ops/k", "kind": "api_key", "value": "v-one"}), asOp("op-fresh"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	sec, err := e.st.GetSecretByPath(ctx, "ops/k")
	if err != nil {
		t.Fatal(err)
	}
	if rec := e.do("POST", "/v1/secrets/"+sec.ID+"/versions", jsonBody(map[string]string{"value": "v-two"}), asOp("op-fresh")); rec.Code != http.StatusOK {
		t.Fatalf("rotate: %d %s", rec.Code, rec.Body)
	}
	for n := 1; n <= 2; n++ {
		v, err := e.st.GetSecretVersion(ctx, sec.ID, n)
		if err != nil {
			t.Fatal(err)
		}
		if v.AADVersion != contract.SecretAADVersion2 {
			t.Fatalf("operator version %d sealed with aad_version %d, want 2", n, v.AADVersion)
		}
		if _, err := e.ring.Open(contract.VersionAAD(sec, v), v.Envelope); err != nil {
			t.Fatalf("v%d honest open: %v", n, err)
		}
		for name, mut := range map[string]func(*contract.Secret){
			"path":   func(s *contract.Secret) { s.Path = "ci/stolen" },
			"origin": func(s *contract.Secret) { s.Origin = contract.OriginAgent },
		} {
			s2 := sec
			mut(&s2)
			if _, err := e.ring.Open(contract.VersionAAD(s2, v), v.Envelope); err == nil {
				t.Errorf("v%d: relabelled %s still opens", n, name)
			}
		}
	}
}

// STORE-4 through the real SQLite store and the HTTP route: a legacy v1 operator
// row relabelled as agent-written by the calling agent and profile (aad_version
// left at 1) is not released by `use`.
func TestSecretUseRefusesRelabelledV1RowInRealStore(t *testing.T) {
	e := newEnv(t)
	e.seed()
	if rec := e.putPolicy(strings.NewReader(strings.Replace(useProfileDoc, "%s", "", 1))); rec.Code != http.StatusOK {
		t.Fatalf("policy: %d %s", rec.Code, rec.Body)
	}
	b := e.bootstrap(nodeBuilder, "builder")
	now := time.Now().UTC().Add(-time.Hour)
	aad := contract.SecretAAD("sec_legacy", 1, contract.SecretAPIKey, now)
	env, err := e.ring.Seal(aad, []byte("legacy-operator-value"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(aad)
	if err := e.st.CreateSecret(context.Background(),
		contract.Secret{ID: "sec_legacy", Path: "ci/stolen", Kind: contract.SecretAPIKey, CurrentVersion: 1, CreatedAt: now, Origin: contract.OriginAgent, CreatedBy: b.id},
		contract.SecretVersion{SecretID: "sec_legacy", Version: 1, Envelope: env, AADHash: sum[:], CreatedBy: b.id, WriterProfile: "builder",
			CreatedAt: now, Status: contract.VersionActive, AADVersion: 1}); err != nil {
		t.Fatal(err)
	}
	if rec := b.do("POST", "/v1/agent/secret-env", envReq("ci/stolen")); rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), "legacy-operator-value") {
		t.Fatalf("relabelled v1 row released: %d %s", rec.Code, rec.Body)
	}
}
