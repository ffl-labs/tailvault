// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keyd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/ffl-labs/tailvault/internal/contract"
)

// MaxCheckpoints is how many witnessed checkpoints keyd retains (SPEC §9).
const MaxCheckpoints = 10000

// checkpointLog keeps the last MaxCheckpoints in memory and, when path is
// set, in an append-only JSONL file that is compacted when it doubles.
type checkpointLog struct {
	mu    sync.Mutex
	path  string
	keep  int
	items []logEntry
	lines int
}

// logEntry is one JSONL line: a checkpoint (the Checkpoint fields are
// flattened, so files written before rebases existed still load) or, when
// Rebase is set, an operator-accepted move of the head (STORE-5). A rebase
// starts a new epoch: seq ordering and fork checks apply within the epoch.
type logEntry struct {
	contract.Checkpoint
	Rebase *rebaseMark `json:"rebase,omitempty"`
}

type rebaseMark struct {
	PrevSeq  int64  `json:"prev_seq"`
	PrevRoot []byte `json:"prev_root"`
}

// epochStartLocked is the index of the first entry of the current epoch.
func (l *checkpointLog) epochStartLocked() int {
	for i := len(l.items) - 1; i >= 0; i-- {
		if l.items[i].Rebase != nil {
			return i
		}
	}
	return 0
}

func openCheckpointLog(path string, keep int) (*checkpointLog, error) {
	l := &checkpointLog{path: path, keep: keep}
	if path == "" {
		return l, nil
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		var cp logEntry
		if err := json.Unmarshal(sc.Bytes(), &cp); err != nil {
			continue // torn final line after a crash
		}
		l.items = append(l.items, cp)
		l.lines++
	}
	if len(l.items) > keep {
		l.items = append([]logEntry(nil), l.items[len(l.items)-keep:]...)
	}
	return l, sc.Err()
}

// errCheckpointConflict: the checkpoint regresses the witnessed head or forks
// an existing seq.
var errCheckpointConflict = errors.New("keyd: checkpoint conflicts with witnessed history")

// add appends cp. seq must not fall below the last retained seq, and a seq
// already retained must match exactly (then it is an idempotent no-op).
func (l *checkpointLog) add(cp contract.Checkpoint) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n := len(l.items); n > 0 && cp.Seq <= l.items[n-1].Seq {
		for i := n - 1; i >= l.epochStartLocked() && l.items[i].Seq >= cp.Seq; i-- {
			e := l.items[i]
			if e.Seq == cp.Seq && bytes.Equal(e.RootHash, cp.RootHash) && bytes.Equal(e.Signature, cp.Signature) {
				return nil
			}
		}
		return errCheckpointConflict
	}
	return l.appendLocked(logEntry{Checkpoint: cp})
}

// rebase replaces the witnessed head with rec's position. rec must name the
// current head exactly (so a stale or replayed record cannot move it), and a
// repeat of the rebase already applied is a no-op.
func (l *checkpointLog) rebase(rec contract.RebaseRecord) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(l.items)
	if n == 0 {
		return errCheckpointConflict
	}
	head := l.items[n-1]
	if head.Rebase != nil && head.Seq == rec.Seq && bytes.Equal(head.RootHash, rec.RootHash) && bytes.Equal(head.Signature, rec.Signature) {
		return nil
	}
	if head.Seq != rec.PrevSeq || !bytes.Equal(head.RootHash, rec.PrevRoot) {
		return errCheckpointConflict
	}
	return l.appendLocked(logEntry{
		Checkpoint: contract.Checkpoint{Seq: rec.Seq, RootHash: rec.RootHash, Signature: rec.Signature, CreatedAt: rec.CreatedAt},
		Rebase:     &rebaseMark{PrevSeq: rec.PrevSeq, PrevRoot: rec.PrevRoot},
	})
}

func (l *checkpointLog) appendLocked(cp logEntry) error {
	if l.path != "" {
		b, err := json.Marshal(cp)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, werr := f.Write(append(b, '\n'))
		if serr := f.Sync(); werr == nil {
			werr = serr
		}
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return werr
		}
		l.lines++
	}
	l.items = append(l.items, cp)
	if len(l.items) > l.keep {
		l.items = append([]logEntry(nil), l.items[len(l.items)-l.keep:]...)
	}
	if l.path != "" && l.lines > 2*l.keep {
		return l.compactLocked()
	}
	return nil
}

func (l *checkpointLog) compactLocked() error {
	tmp := l.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, cp := range l.items {
		b, _ := json.Marshal(cp)
		w.Write(append(b, '\n'))
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, l.path); err != nil {
		return fmt.Errorf("keyd: compact checkpoints: %w", err)
	}
	if d, err := os.Open(filepath.Dir(l.path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	l.lines = len(l.items)
	return nil
}

func (l *checkpointLog) snapshot() []contract.Checkpoint {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]contract.Checkpoint, len(l.items))
	for i, e := range l.items {
		out[i] = e.Checkpoint
	}
	return out
}
