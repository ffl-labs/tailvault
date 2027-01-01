// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package api_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/ffl-labs/tailvault/internal/api"
	"github.com/ffl-labs/tailvault/internal/contract"
)

// delFailStore fails DeleteSecret (also inside Tx) once armed.
type delFailStore struct {
	contract.Store
	fail atomic.Bool
}

func (d *delFailStore) DeleteSecret(ctx context.Context, id string) error {
	if d.fail.Load() {
		return errors.New("disk on fire")
	}
	return d.Store.DeleteSecret(ctx, id)
}

func (d *delFailStore) Tx(ctx context.Context, fn func(tx contract.Store) error) error {
	return d.Store.Tx(ctx, func(tx contract.Store) error {
		return fn(&txDelFail{Store: tx, d: d})
	})
}

type txDelFail struct {
	contract.Store
	d *delFailStore
}

func (t *txDelFail) DeleteSecret(ctx context.Context, id string) error {
	if t.d.fail.Load() {
		return errors.New("disk on fire")
	}
	return t.Store.DeleteSecret(ctx, id)
}

// nthDeleteAudit fails the k-th secret.delete append (1-based) and no other.
type nthDeleteAudit struct {
	failAudit
	k int32
	n atomic.Int32
}

func (f *nthDeleteAudit) Append(ctx context.Context, e contract.Event) (int64, error) {
	if e.Action == "secret.delete" && f.n.Add(1) == f.k {
		return 0, errors.New("audit unavailable")
	}
	return f.inner.Append(ctx, e)
}

func (e *senv) wantFailedEvents(announced, failed int) {
	e.t.Helper()
	if got := len(e.auditEvents("secret.delete")); got != announced {
		e.t.Fatalf("secret.delete events: %d, want %d", got, announced)
	}
	evs := e.auditEvents("secret.delete.failed")
	if len(evs) != failed {
		e.t.Fatalf("secret.delete.failed events: %d, want %d", len(evs), failed)
	}
	for _, ev := range evs {
		if ev.Meta["deleted"] != false {
			e.t.Fatalf("failed event without deleted=false: %+v", ev.Meta)
		}
	}
}

// The store delete fails after the audit event: nothing is deleted and each
// announced delete is followed by a failed event.
func TestSingleDeleteStoreFailureWritesFailedEvent(t *testing.T) {
	var fs *delFailStore
	e := moveEnv(t, func(c *api.Config) { fs = &delFailStore{Store: c.Store}; c.Store = fs })
	a := e.bulkSecret("fail/a")
	fs.fail.Store(true)
	if rec := e.do("DELETE", "/v1/secrets/"+a.ID, nil, asOp("op-fresh")); rec.Code < 500 {
		t.Fatalf("delete with a failing store: %d %s", rec.Code, rec.Body)
	}
	if !e.secretExists("fail/a") {
		t.Fatal("secret gone although the delete failed")
	}
	e.wantFailedEvents(1, 1)
}

func TestBulkDeleteStoreFailureWritesFailedEvents(t *testing.T) {
	var fs *delFailStore
	e := moveEnv(t, func(c *api.Config) { fs = &delFailStore{Store: c.Store}; c.Store = fs })
	e.bulkSecret("fail/a")
	e.bulkSecret("fail/b")
	e.bulkSecret("fail/c")
	fs.fail.Store(true)
	rec := e.do("POST", "/v1/secrets/delete", jsonBody(map[string]any{"prefixes": []string{"fail/"}}), asOp("op-fresh"))
	if rec.Code < 500 {
		t.Fatalf("bulk delete with a failing store: %d %s", rec.Code, rec.Body)
	}
	for _, p := range []string{"fail/a", "fail/b", "fail/c"} {
		if !e.secretExists(p) {
			t.Fatalf("%s gone although the delete failed", p)
		}
	}
	e.wantFailedEvents(3, 3)
}

// The audit log fails on the third append of a bulk batch: nothing is
// deleted, the two events already written are marked failed.
func TestBulkDeleteAuditFailsPartwayMarksEarlierEventsFailed(t *testing.T) {
	e := moveEnv(t, func(c *api.Config) { c.Audit = &nthDeleteAudit{failAudit: failAudit{inner: c.Audit}, k: 3} })
	e.bulkSecret("part/a")
	e.bulkSecret("part/b")
	e.bulkSecret("part/c")
	rec := e.do("POST", "/v1/secrets/delete", jsonBody(map[string]any{"prefixes": []string{"part/"}}), asOp("op-fresh"))
	if rec.Code != 500 {
		t.Fatalf("bulk delete with the audit log failing partway: %d %s", rec.Code, rec.Body)
	}
	for _, p := range []string{"part/a", "part/b", "part/c"} {
		if !e.secretExists(p) {
			t.Fatalf("%s deleted without a complete audit trail", p)
		}
	}
	e.wantFailedEvents(2, 2)
}
