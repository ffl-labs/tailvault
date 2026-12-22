// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package ui

import (
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// SUPPLY-3: monaco-editor vendors DOMPurify; the shipped bundle must carry >= 3.5.0
// (GHSA-hrxw-jjj6-2g2j, GHSA-qm7q-q8h9-jg8q).
func TestEmbeddedDOMPurifyNotVulnerable(t *testing.T) {
	re := regexp.MustCompile("\\.version=`(\\d+)\\.(\\d+)\\.(\\d+)`,[a-z]\\.removed=\\[\\]")
	found := false
	err := fs.WalkDir(dist, "dist", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".js") {
			return err
		}
		b, err := dist.ReadFile(p)
		if err != nil {
			return err
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			found = true
			maj, _ := strconv.Atoi(m[1])
			min, _ := strconv.Atoi(m[2])
			if maj < 3 || (maj == 3 && min < 5) {
				t.Errorf("%s embeds DOMPurify %s.%s.%s; need >= 3.5.0", p, m[1], m[2], m[3])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("no DOMPurify version marker found in embedded dist (bundle layout changed?)")
	}
}
