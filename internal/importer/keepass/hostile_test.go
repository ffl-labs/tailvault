// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package keepass

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// Comments split one element's text into many CharData tokens; concatenation
// must stay linear (it used to be quadratic: 57 KB took over a minute).
func TestXMLCommentSplitTextIsLinear(t *testing.T) {
	const n = 300_000
	var b strings.Builder
	b.WriteString("<KeePassFile><Root><Group><Entry><String><Key>Password</Key><Value>")
	b.WriteString(strings.Repeat("a<!---->", n))
	b.WriteString("</Value></String></Entry></Group></Root></KeePassFile>")
	start := time.Now()
	root, err := parseXML(context.Background(), []byte(b.String()), innerStream{})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("parse took %v", d)
	}
	v := root.child("Root").child("Group").child("Entry").child("String").childText("Value")
	if len(v) != n {
		t.Fatalf("value length %d", len(v))
	}
}

func TestXMLParseHonoursContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := parseXML(ctx, []byte("<KeePassFile><a/></KeePassFile>"), innerStream{}); err == nil {
		t.Fatal("cancelled context ignored")
	}
}

func TestReadBoundedRejectsOversizeAndDevices(t *testing.T) {
	p := t.TempDir() + "/k"
	os.WriteFile(p, bytes.Repeat([]byte("x"), 100), 0o600)
	if _, err := readBounded(p, 99); err == nil {
		t.Fatal("oversize accepted")
	}
	if b, err := readBounded(p, 100); err != nil || len(b) != 100 {
		t.Fatal(err)
	}
	if _, err := readBounded("/dev/zero", 1<<20); err == nil {
		t.Fatal("/dev/zero accepted")
	}
}
