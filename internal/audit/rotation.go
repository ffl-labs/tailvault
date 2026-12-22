// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"sort"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// ActionMKRotate is the audit action recorded by an MK rotation (CRYPTO-5).
// The audit checkpoint key is derived from MK, so a rotation changes it. The
// event carries the retired and the new public key; checkpoints with a lower
// seq verify under the retired key. The new key signs a checkpoint at the
// event's own seq, which pins the transition into the signed chain.
const ActionMKRotate = "system.mk_rotate"

// Meta keys of an ActionMKRotate event.
const (
	MetaAuditPubOld = "audit_pub_old"
	MetaAuditPubNew = "audit_pub_new"
	MetaKeyIDOld    = "key_id_old"
	MetaKeyIDNew    = "key_id_new"
	// MetaTransitionSig is a hex ed25519 signature by the RETIRED audit key
	// over TransitionMessage: it proves the holder of the old key authorised
	// the new one.
	MetaTransitionSig = "transition_sig"
)

// TransitionMessage is what the retired audit key signs in a system.mk_rotate
// event: the seq, the hash of the previous event and both public keys.
func TransitionMessage(seq int64, prevHash []byte, oldPub, newPub ed25519.PublicKey) []byte {
	return contract.TransitionMessage(seq, prevHash, oldPub, newPub)
}

// rotations is the ordered list of MK-rotation transitions in the log.
type rotations []rotation

type rotation struct {
	seq      int64
	prevHash []byte
	oldPub   ed25519.PublicKey
	newPub   ed25519.PublicKey
	sig      []byte
}

// authenticate checks that the transitions form one signed chain and returns
// the failing seq and reason (0 when sound). cpAt maps seq to the stored
// checkpoint. cur is the current audit key (nil while sealed).
//
// Every transition needs (a) a checkpoint at exactly its seq that verifies
// under its new key, (b) a signature by its old key over the transition,
// (c) old key == the previous transition's new key. The last new key must be
// the current key when it is known. Without these a database writer could
// invent a transition naming an attacker key and re-sign earlier history.
func (r rotations) authenticate(cpAt map[int64]contract.Checkpoint, cur ed25519.PublicKey) (int64, string) {
	for i, t := range r {
		cp, ok := cpAt[t.seq]
		if !ok || !VerifyCheckpointSignature(t.newPub, cp) {
			return t.seq, "unauthenticated key transition (no pin checkpoint under the new key)"
		}
		if len(t.sig) != ed25519.SignatureSize || !ed25519.Verify(t.oldPub, TransitionMessage(t.seq, t.prevHash, t.oldPub, t.newPub), t.sig) {
			return t.seq, "unauthenticated key transition (bad signature by the retired key)"
		}
		if i > 0 && !bytes.Equal(r[i-1].newPub, t.oldPub) {
			return t.seq, "key transitions do not chain"
		}
	}
	if len(r) > 0 && cur != nil && !bytes.Equal(r[len(r)-1].newPub, cur) {
		return r[len(r)-1].seq, "last key transition does not lead to the current audit key"
	}
	return 0, ""
}

// pubFor returns the retired key that signed a checkpoint at seq, or false
// when the checkpoint was signed by the current key.
func (r rotations) pubFor(seq int64) (ed25519.PublicKey, bool) {
	i := sort.Search(len(r), func(i int) bool { return r[i].seq > seq })
	if i == len(r) {
		return nil, false
	}
	return r[i].oldPub, true
}

func loadRotations(ctx context.Context, st contract.Store) (rotations, error) {
	var out rotations
	from := int64(1)
	for {
		evs, err := st.ListAuditEvents(ctx, contract.AuditFilter{FromSeq: from, Action: ActionMKRotate, Limit: exportBatch})
		if err != nil {
			return nil, err
		}
		for _, e := range evs {
			get := func(k string, n int) []byte {
				s, _ := e.Meta[k].(string)
				b, err := hex.DecodeString(s)
				if err != nil || len(b) != n {
					return nil
				}
				return b
			}
			oldPub, newPub := get(MetaAuditPubOld, ed25519.PublicKeySize), get(MetaAuditPubNew, ed25519.PublicKeySize)
			if oldPub == nil || newPub == nil {
				return nil, &contract.ChainError{Seq: e.Seq, Reason: fmt.Sprintf("malformed %s event", ActionMKRotate)}
			}
			out = append(out, rotation{seq: e.Seq, prevHash: e.PrevHash, oldPub: oldPub, newPub: newPub, sig: get(MetaTransitionSig, ed25519.SignatureSize)})
			from = e.Seq + 1
		}
		if len(evs) < exportBatch {
			return out, nil
		}
	}
}
