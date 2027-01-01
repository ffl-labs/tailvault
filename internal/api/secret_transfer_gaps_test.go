// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// hookRing runs hook once, on the first value opened after it is armed: the
// moment between planning an export and sealing it.
type hookRing struct {
	contract.Keyring
	armed atomic.Bool
	hook  func()
}

func (h *hookRing) Open(aad []byte, e contract.Envelope) ([]byte, error) {
	if h.armed.CompareAndSwap(true, false) {
		h.hook()
	}
	return h.Keyring.Open(aad, e)
}

// A secret rotated or moved while its values are being opened must fail the
// export: 409, a failure entry, no file.
func TestTransferExportRefusesASecretThatChangedMeanwhile(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(p *xfPair)
	}{
		{"rotated", func(p *xfPair) {
			sec := p.src.mustSecret("old/tools/beta/PASS")
			rec := p.src.do("POST", "/v1/secrets/"+sec.ID+"/versions", jsonBody(map[string]any{"value": xfCanary + "-rotated"}), asOp("op-fresh"))
			if rec.Code != 200 {
				t.Errorf("rotate: %d %s", rec.Code, rec.Body)
			}
		}},
		{"moved", func(p *xfPair) {
			moves := []moveSpec{mvSpec("old/tools/beta/PASS", "elsewhere/PASS")}
			if rec := p.src.applyMove(moves, nil, p.src.preview(moves, nil)); rec.Code != 200 {
				t.Errorf("move: %d %s", rec.Code, rec.Body)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ring *hookRing
			p := newXfPair(t, []func(*api.Config){func(c *api.Config) {
				ring = &hookRing{Keyring: c.Keyring}
				c.Keyring = ring
			}}, nil)
			p.seedFolder()
			p.keygen()
			ring.hook = func() { tc.change(p) }
			ring.armed.Store(true)
			r := p.export("old/", "--apply")
			if r.e == nil {
				t.Fatalf("an export of a secret that changed meanwhile succeeded:\n%s", r.out)
			}
			if !strings.Contains(r.all(), "changed while it was exported") {
				t.Fatalf("not the changed-secret refusal: %v\n%s", r.e, r.all())
			}
			if _, err := os.Stat(p.file); err == nil {
				t.Fatal("a refused export made a file")
			}
			got := p.src.auditActions()
			if countAction(got, "secret.export.failed") != 1 || countAction(got, "secret.export.sealed") != 0 {
				t.Fatalf("audit: %v", got)
			}
			if ev := p.src.auditEvents("secret.export.failed")[0]; ev.Meta["code"] != string(contract.CodeConflict) {
				t.Fatalf("failure code %v, want %s", ev.Meta["code"], contract.CodeConflict)
			}
			p.scan()
		})
	}
}

// beforeTx runs hook once, just before the first transaction after it is armed:
// the moment between the import's plan and its transaction.
type beforeTx struct {
	contract.Store
	armed atomic.Bool
	hook  func()
}

func (b *beforeTx) Tx(ctx context.Context, fn func(tx contract.Store) error) error {
	if b.armed.CompareAndSwap(true, false) {
		b.hook()
	}
	return b.Store.Tx(ctx, fn)
}

// State that changes between the plan and the transaction is caught by the
// re-plan inside the transaction: 409, nothing written, a failure entry.
func TestTransferImportReplansInsideTheTransaction(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(p *xfPair)
	}{
		{"secret appears at a target", func(p *xfPair) { p.dst.mk("tools/beta/PASS", "password", "appeared", nil) }},
		{"live alias appears at a target", func(p *xfPair) {
			// What a move leaves behind, written directly: a move takes the same
			// lock as the import.
			sec := p.dst.mk("elsewhere/ROOT", "generic", "moved-away", nil)
			a := contract.SecretAlias{OldPath: "ROOT", SecretID: sec.ID, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(30 * 24 * time.Hour)}
			if err := p.dst.st.PutSecretAlias(context.Background(), a); err != nil {
				t.Errorf("alias: %v", err)
			}
		}},
		{"policy changes", func(p *xfPair) {
			// A new policy version written directly: applying one takes the same
			// lock as the import. Only the digest of the plan notices it.
			d, err := p.dst.st.LatestPolicyDoc(context.Background())
			if err != nil {
				t.Errorf("latest policy: %v", err)
				return
			}
			d.Version++
			d.SHA256 = strings.Repeat("ab", 32)
			d.AppliedAt = time.Now()
			if err := p.dst.st.InsertPolicyDoc(context.Background(), d); err != nil {
				t.Errorf("policy: %v", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var bt beforeTx
			p := newXfPair(t, nil, []func(*api.Config){func(c *api.Config) { bt.Store = c.Store; c.Store = &bt }})
			p.seedFolder()
			p.keygen()
			p.exportOK("old/")
			before := ""
			bt.hook = func() {
				tc.change(p)
				before = p.dst.snapshot()
			}
			bt.armed.Store(true)
			r := p.importApply("old/")
			if r.e == nil {
				t.Fatalf("an import over state that changed meanwhile succeeded:\n%s", r.out)
			}
			if after := p.dst.snapshot(); after != before {
				t.Fatalf("a refused import changed the destination (hook ran: %v)\nbefore:\n%s\nafter:\n%s\nout:%s", before != "", before, after, r.all())
			}
			for _, path := range []string{"tools/alpha/TOKEN", "docs/NOTE"} {
				if _, err := p.dst.st.GetSecretByPath(context.Background(), path); err == nil {
					t.Fatalf("%s was created by a refused import", path)
				}
			}
			got := p.dst.auditActions()
			if countAction(got, "secret.transfer_import.failed") != 1 {
				t.Fatalf("audit: %v", got)
			}
			// The refusal is a conflict (409), not some unrelated failure.
			if ev := p.dst.auditEvents("secret.transfer_import.failed")[0]; ev.Meta["code"] != string(contract.CodeConflict) {
				t.Fatalf("failure code %v, want %s\n%s", ev.Meta["code"], contract.CodeConflict, r.all())
			}
			if _, err := os.Stat(p.file); err != nil {
				t.Fatal("the transfer file was deleted after a refused import")
			}
			p.scan()
		})
	}
}

// A secret at the target that carries the transfer id but has another kind is a
// collision, not an earlier import of this transfer.
func TestTransferSameIDOtherKindIsACollision(t *testing.T) {
	e := moveEnv(t)
	if rec := e.rawImport("old/", []api.TransferImportItem{{Path: "old/a", Kind: "generic", Value: xfCanary + "-a"}}); rec.Code != 200 {
		t.Fatalf("first import: %d %s", rec.Code, rec.Body)
	}
	before := e.snapshot()
	rec := e.rawImport("old/", []api.TransferImportItem{{Path: "old/a", Kind: "api_key", Value: xfCanary + "-a"}})
	res := decode[api.SecretImportBatchResult](t, rec)
	if rec.Code != 200 || res.AlreadyImported || res.OK || len(res.Problems) != 1 || res.Problems[0].Code != "exists" {
		t.Fatalf("same id, other kind: %d %+v", rec.Code, res)
	}
	// The same kind is still recognised as an earlier import of this transfer.
	dry := api.SecretImportBatchRequest{TransferID: strings.Repeat("12", 16), Strip: "old/", FileSHA256: strings.Repeat("34", 32),
		Items: []api.TransferImportItem{{Path: "old/a", Kind: "generic"}}}
	rec = e.do("POST", "/v1/secrets/import-batch?dry_run=true", jsonBody(dry), asOp("op-fresh"))
	if res := decode[api.SecretImportBatchResult](t, rec); rec.Code != 200 || !res.AlreadyImported {
		t.Fatalf("same id, same kind: %d %+v", rec.Code, res)
	}
	if e.snapshot() != before {
		t.Fatal("a refused or repeated import changed the vault")
	}
}

// A stored service (PUT /v1/services) that names a path is listed as a
// reference of the secret that arrives there.
func TestTransferDryRunListsStoredServiceReference(t *testing.T) {
	e := moveEnv(t)
	// The service is written to the store directly: the API refuses a service whose
	// secret does not exist yet, but one can name a path that is created later.
	if err := e.st.UpsertService(context.Background(), contract.ServiceRecord{ID: "svc_test", Name: "stored-svc", CreatedAt: time.Now(),
		Spec: contract.ServiceSpec{Name: "stored-svc", Upstream: "https://api.example.com", Secret: "apps/web/KEY"}}); err != nil {
		t.Fatal(err)
	}
	dry := api.SecretImportBatchRequest{TransferID: strings.Repeat("12", 16), Strip: "old/", FileSHA256: strings.Repeat("34", 32),
		Items: []api.TransferImportItem{{Path: "old/apps/web/KEY", Kind: "api_key"}, {Path: "old/apps/web/OTHER", Kind: "api_key"}}}
	rec := e.do("POST", "/v1/secrets/import-batch?dry_run=true", jsonBody(dry), asOp("op-fresh"))
	if rec.Code != 200 {
		t.Fatalf("dry run: %d %s", rec.Code, rec.Body)
	}
	res := decode[api.SecretImportBatchResult](t, rec)
	by := map[string]api.ImportBatchItem{}
	for _, it := range res.Items {
		by[it.To] = it
	}
	if got := by["apps/web/KEY"].Access.ReferencedBy; got != "stored service stored-svc" {
		t.Fatalf("referenced_by = %q", got)
	}
	if got := by["apps/web/OTHER"].Access.ReferencedBy; got != "" {
		t.Fatalf("an unreferenced path is referenced by %q", got)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("no warning that existing rules apply at once")
	}
}
