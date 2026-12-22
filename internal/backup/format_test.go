// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/ffl-labs/tailvault/internal/backup"
	"github.com/ffl-labs/tailvault/internal/crypto"
)

func openRaw(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func testRing(t *testing.T) *crypto.Keyring {
	t.Helper()
	mk, _ := crypto.GenerateMK()
	r := crypto.NewKeyring()
	if err := r.Unlock(mk); err != nil {
		t.Fatal(err)
	}
	return r
}

func encrypt(t *testing.T, r *crypto.Keyring, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := backup.Encrypt(&buf, bytes.NewReader(plain), r, backup.Header{CreatedAt: time.Unix(1, 0), MKWrappedKeyd: []byte("k"), MKWrappedRecovery: []byte("r")}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func decrypt(r *crypto.Keyring, ct []byte) ([]byte, error) {
	rd := bytes.NewReader(ct)
	h, raw, err := backup.ReadHeader(rd)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	err = backup.DecryptBody(&out, rd, raw, h, r)
	return out.Bytes(), err
}

func TestFormatRoundTripSizes(t *testing.T) {
	r := testRing(t)
	const chunk = 1 << 20
	for _, n := range []int{0, 1, chunk - 1, chunk, chunk + 1, 2 * chunk, 2*chunk + 5} {
		plain := make([]byte, n)
		rand.Read(plain)
		got, err := decrypt(r, encrypt(t, r, plain))
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("size %d: err=%v equal=%v", n, err, bytes.Equal(got, plain))
		}
	}
}

func TestFormatRejectsTamperTruncationReorderWrongKey(t *testing.T) {
	r := testRing(t)
	plain := make([]byte, 3*(1<<20)+10)
	rand.Read(plain)
	ct := encrypt(t, r, plain)

	// every single-byte flip in sampled positions (header, framing, body, tags)
	for _, pos := range []int{3, 10, 40, 100, 300, len(ct) / 2, len(ct) - 1, len(ct) - 20} {
		bad := append([]byte(nil), ct...)
		bad[pos] ^= 0x01
		if _, err := decrypt(r, bad); err == nil {
			t.Fatalf("flip at %d accepted", pos)
		}
	}
	// truncation at every kind of boundary: mid-frame, at a frame boundary, header only
	for _, cut := range []int{len(ct) - 1, len(ct) - 100, len(ct) - (10 + 4 + 16), 60} {
		if _, err := decrypt(r, ct[:cut]); err == nil {
			t.Fatalf("truncation to %d accepted", cut)
		}
	}
	// drop the last frame at the exact frame boundary (4+10+16 bytes)
	if _, err := decrypt(r, ct[:len(ct)-(4+10+16)]); err == nil {
		t.Fatal("dropping the final frame accepted")
	}
	// trailing garbage
	if _, err := decrypt(r, append(append([]byte(nil), ct...), 0)); err == nil {
		t.Fatal("trailing data accepted")
	}
	// wrong key
	if _, err := decrypt(testRing(t), ct); err == nil {
		t.Fatal("wrong key accepted")
	}
	// reorder two full frames
	hdrLen := 6 + 4 + int(ct[6])<<24 | int(ct[7])<<16 | int(ct[8])<<8 | int(ct[9])
	f := 4 + (1 << 20) + 16
	swapped := append([]byte(nil), ct...)
	copy(swapped[hdrLen:], ct[hdrLen+f:hdrLen+2*f])
	copy(swapped[hdrLen+f:], ct[hdrLen:hdrLen+f])
	if _, err := decrypt(r, swapped); err == nil {
		t.Fatal("reordered frames accepted")
	}
	// garbage / empty input
	for _, g := range [][]byte{nil, []byte("hello"), []byte("TVBK1\n\xff\xff\xff\xff")} {
		if _, err := decrypt(r, g); err == nil {
			t.Fatal("garbage accepted")
		}
	}
}

// Two snapshots of the same data under the same key differ (fresh salt), so
// counter nonces can never repeat across files.
func TestFormatFreshSaltPerFile(t *testing.T) {
	r := testRing(t)
	a, b := encrypt(t, r, []byte("same")), encrypt(t, r, []byte("same"))
	if bytes.Equal(a, b) {
		t.Fatal("identical ciphertext for two encryptions")
	}
}

func TestNameValidationRejectsTraversal(t *testing.T) {
	ctx := context.Background()
	d := backup.DirTarget{Dir: t.TempDir()}
	for _, n := range []string{"../x", "tailvault-20260101T000000Z.tvbk/../../x", "/etc/passwd", "-rf", "tailvault-1.tvbk", ""} {
		if _, err := d.Get(ctx, n); err == nil {
			t.Fatalf("Get(%q) allowed", n)
		}
		if err := d.Delete(ctx, n); err == nil {
			t.Fatalf("Delete(%q) allowed", n)
		}
		if err := d.Put(ctx, n, strings.NewReader("x")); err == nil {
			t.Fatalf("Put(%q) allowed", n)
		}
	}
}

// ---- SigV4 ----

// AWS documentation's "GET Object" example (Range header), a fixed vector.
func TestSigV4AWSDocVector(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	req.Header.Set("Range", "bytes=0-9")
	backup.SignV4ForTest(req, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "us-east-1",
		"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "", time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("\ngot  %s\nwant %s", got, want)
	}
}

// fakeS3 is a minimal path-style S3 that checks the payload hash of PUTs and
// that every request is SigV4-signed.
type fakeS3 struct {
	mu   sync.Mutex
	objs map[string][]byte
	mod  map[string]time.Time
	t    *testing.T
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AK/") {
		http.Error(w, "unsigned", http.StatusForbidden)
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/bkt/")
	switch {
	case r.Method == "GET" && r.URL.Path == "/bkt" && r.URL.Query().Get("list-type") == "2":
		prefix := r.URL.Query().Get("prefix")
		var keys []string
		for k := range f.objs {
			if strings.HasPrefix(k, prefix) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		start := 0
		if tok := r.URL.Query().Get("continuation-token"); tok != "" {
			fmt.Sscanf(tok, "%d", &start)
		}
		type c struct {
			Key          string
			LastModified time.Time
		}
		res := struct {
			XMLName               xml.Name `xml:"ListBucketResult"`
			Contents              []c
			IsTruncated           bool
			NextContinuationToken string
		}{}
		end := min(start+2, len(keys)) // tiny pages: exercise pagination
		for _, k := range keys[start:end] {
			res.Contents = append(res.Contents, c{k, f.mod[k]})
		}
		if end < len(keys) {
			res.IsTruncated, res.NextContinuationToken = true, fmt.Sprint(end)
		}
		xml.NewEncoder(w).Encode(res)
	case r.Method == "PUT":
		b, _ := io.ReadAll(r.Body)
		h := r.Header.Get("x-amz-content-sha256")
		sum := sha256Hex(b)
		if h != sum {
			f.t.Errorf("payload hash header %s != body hash %s", h, sum)
			http.Error(w, "bad hash", 400)
			return
		}
		f.objs[p] = b
		f.mod[p] = time.Now()
	case r.Method == "GET":
		b, ok := f.objs[p]
		if !ok {
			http.Error(w, "nope", 404)
			return
		}
		w.Write(b)
	case r.Method == "DELETE":
		delete(f.objs, p)
		w.WriteHeader(204)
	default:
		http.Error(w, "?", 400)
	}
}

func TestS3TargetRoundTrip(t *testing.T) {
	ctx := context.Background()
	f := &fakeS3{objs: map[string][]byte{}, mod: map[string]time.Time{}, t: t}
	hs := httptest.NewServer(f)
	defer hs.Close()
	f.objs["pfx/other.txt"] = []byte("foreign")
	f.objs["pfx/"+"tailvault-notes.txt"] = []byte("foreign2")
	tg, err := backup.ParseTarget("s3://bkt/pfx?endpoint="+url.QueryEscape(hs.URL)+"&region=eu-west-1", func(k string) string {
		return map[string]string{"AWS_ACCESS_KEY_ID": "AK", "AWS_SECRET_ACCESS_KEY": "SK"}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for i := 0; i < 5; i++ {
		n := backup.SnapshotName(time.Date(2026, 1, 1+i, 0, 0, 0, 0, time.UTC))
		names = append(names, n)
		if err := tg.Put(ctx, n, strings.NewReader("payload-"+n)); err != nil {
			t.Fatal(err)
		}
	}
	objs, err := tg.List(ctx)
	if err != nil || len(objs) != 5 {
		t.Fatalf("list: %v %v", objs, err)
	}
	for i, o := range objs {
		if o.Name != names[i] {
			t.Fatalf("order %v", objs)
		}
	}
	rc, err := tg.Get(ctx, names[2])
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rc)
	rc.Close()
	if string(b) != "payload-"+names[2] {
		t.Fatalf("%s", b)
	}
	if err := tg.Delete(ctx, names[0]); err != nil {
		t.Fatal(err)
	}
	if objs, _ := tg.List(ctx); len(objs) != 4 {
		t.Fatalf("after delete: %v", objs)
	}
	if _, err := tg.Get(ctx, "../../etc"); err == nil {
		t.Fatal("name not validated")
	}
}

func TestParseTargetErrors(t *testing.T) {
	noenv := func(string) string { return "" }
	for _, s := range []string{"", "s3://bkt/p", "restic:", "restic:--evil", "s3://Bad_Bucket/x"} {
		if _, err := backup.ParseTarget(s, noenv); err == nil {
			t.Fatalf("%q accepted", s)
		}
	}
	if tg, err := backup.ParseTarget("/var/backups/tv", noenv); err != nil || tg.(backup.DirTarget).Dir != "/var/backups/tv" {
		t.Fatalf("bare path: %v %v", tg, err)
	}
}

// ---- restic (fake restic script) ----

const fakeRestic = `#!/bin/sh
# minimal restic stand-in: repo is a directory, from RESTIC_REPOSITORY
repo="$RESTIC_REPOSITORY"
if [ -n "$RESTIC_ENV_DUMP" ]; then env > "$RESTIC_ENV_DUMP"; printf '%s\n' "$@" > "$RESTIC_ENV_DUMP.argv"; fi
mkdir -p "$repo"
cmd="$1"; shift
case "$cmd" in
backup)
  while [ $# -gt 0 ]; do case "$1" in --stdin-filename) fn="$2"; shift 2;; *) shift;; esac; done
  id="$(date +%s%N)-$$"
  mkdir "$repo/$id"; cat > "$repo/$id/data"; echo "$fn" > "$repo/$id/path";;
snapshots)
  printf '['; sep=''
  for d in "$repo"/*/; do [ -f "$d/path" ] || continue
    printf '%s{"id":"%s","time":"2026-01-01T00:00:00Z","paths":["%s"]}' "$sep" "$(basename "$d")" "/$(cat "$d/path")"; sep=','
  done; printf ']';;
dump) cat "$repo/$1/data";;
forget) shift; for i in "$@"; do rm -rf "$repo/$i"; done;;
*) exit 2;;
esac
`

func TestResticTargetWithFakeBinary(t *testing.T) {
	ctx := context.Background()
	bin := filepath.Join(t.TempDir(), "restic")
	if err := os.WriteFile(bin, []byte(fakeRestic), 0o755); err != nil {
		t.Fatal(err)
	}
	tg := &backup.ResticTarget{Repo: filepath.Join(t.TempDir(), "repo"), Bin: bin}
	n1 := backup.SnapshotName(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	n2 := backup.SnapshotName(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC))
	for _, n := range []string{n1, n2} {
		if err := tg.Put(ctx, n, strings.NewReader("data-"+n)); err != nil {
			t.Fatal(err)
		}
	}
	objs, err := tg.List(ctx)
	if err != nil || len(objs) != 2 || objs[0].Name != n1 {
		t.Fatalf("%v %v", objs, err)
	}
	rc, err := tg.Get(ctx, n2)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rc)
	if string(b) != "data-"+n2 {
		t.Fatalf("%s", b)
	}
	if err := tg.Delete(ctx, n1); err != nil {
		t.Fatal(err)
	}
	if objs, _ := tg.List(ctx); len(objs) != 1 {
		t.Fatalf("%v", objs)
	}
	if _, err := tg.Get(ctx, n1); err == nil {
		t.Fatal("deleted snapshot still readable")
	}
}

func sha256Hex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
