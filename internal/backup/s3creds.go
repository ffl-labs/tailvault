// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// s3Credentials returns the S3 access key, secret key and session token from
// the environment, falling back to the AWS shared-credentials file named by
// AWS_SHARED_CREDENTIALS_FILE (profile AWS_PROFILE, default "default"). The
// file route keeps secrets out of the process environment. Values are never
// included in errors.
func s3Credentials(getenv func(string) string) (ak, sk, tok string, err error) {
	ak, sk, tok = getenv("AWS_ACCESS_KEY_ID"), getenv("AWS_SECRET_ACCESS_KEY"), getenv("AWS_SESSION_TOKEN")
	if ak != "" && sk != "" {
		return ak, sk, tok, nil
	}
	path := getenv("AWS_SHARED_CREDENTIALS_FILE")
	if path == "" {
		return ak, sk, tok, nil // caller reports the missing credentials
	}
	prof := firstNonEmpty(getenv("AWS_PROFILE"), "default")
	f, err := os.Open(path)
	if err != nil {
		return "", "", "", fmt.Errorf("backup: s3 credentials file: %w", err)
	}
	defer f.Close()
	in := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' && line[len(line)-1] == ']' {
			in = strings.TrimSpace(line[1:len(line)-1]) == prof
			continue
		}
		if !in {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "aws_access_key_id":
			ak = v
		case "aws_secret_access_key":
			sk = v
		case "aws_session_token":
			tok = v
		}
	}
	return ak, sk, tok, sc.Err()
}
