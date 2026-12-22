// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package backup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// S3Target talks to any S3-compatible store (AWS, MinIO, Garage...) with
// path-style addressing and hand-rolled SigV4, so no SDK dependency.
type S3Target struct {
	Endpoint     string // https://host[:port]
	Bucket       string
	Prefix       string // optional key prefix, no leading/trailing slash
	Region       string
	AccessKey    string
	SecretKey    string
	SessionToken string
	HTTP         *http.Client
	Now          func() time.Time
}

var s3SafeRE = regexp.MustCompile(`^[A-Za-z0-9._/-]*$`)

func (s *S3Target) validate() error {
	if !s3SafeRE.MatchString(s.Prefix) || strings.Contains(s.Prefix, "..") || !regexp.MustCompile(`^[a-z0-9.-]{3,63}$`).MatchString(s.Bucket) {
		return errors.New("backup: s3 bucket/prefix contains unsupported characters")
	}
	u, err := url.Parse(s.Endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("backup: bad s3 endpoint")
	}
	return nil
}

func (s *S3Target) client() *http.Client {
	if s.HTTP != nil {
		return s.HTTP
	}
	return &http.Client{Timeout: 10 * time.Minute}
}

func (s *S3Target) key(name string) string {
	if s.Prefix == "" {
		return name
	}
	return s.Prefix + "/" + name
}

func (s *S3Target) newReq(ctx context.Context, method, key string, q url.Values, body io.Reader, payloadHash string) (*http.Request, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	u := strings.TrimRight(s.Endpoint, "/") + "/" + s.Bucket
	if key != "" {
		u += "/" + key
	}
	if len(q) > 0 {
		u += "?" + canonicalQuery(q)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	signV4(req, payloadHash, s.Region, s.AccessKey, s.SecretKey, s.SessionToken, now())
	return req, nil
}

func (s *S3Target) do(req *http.Request, ok ...int) (*http.Response, error) {
	resp, err := s.client().Do(req)
	if err != nil {
		return nil, err
	}
	for _, c := range ok {
		if resp.StatusCode == c {
			return resp, nil
		}
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	resp.Body.Close()
	return nil, fmt.Errorf("backup: s3 %s %s: %s: %s", req.Method, req.URL.Path, resp.Status, strings.TrimSpace(string(b)))
}

func (s *S3Target) Put(ctx context.Context, name string, r io.ReadSeeker) error {
	if err := checkName(name); err != nil {
		return err
	}
	h := sha256.New()
	size, err := io.Copy(h, r)
	if err != nil {
		return err
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return err
	}
	req, err := s.newReq(ctx, http.MethodPut, s.key(name), nil, io.NopCloser(r), hex.EncodeToString(h.Sum(nil)))
	if err != nil {
		return err
	}
	req.ContentLength = size
	resp, err := s.do(req, http.StatusOK)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func (s *S3Target) Get(ctx context.Context, name string) (io.ReadCloser, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	req, err := s.newReq(ctx, http.MethodGet, s.key(name), nil, nil, emptySHA)
	if err != nil {
		return nil, err
	}
	resp, err := s.do(req, http.StatusOK)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

func (s *S3Target) Delete(ctx context.Context, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	req, err := s.newReq(ctx, http.MethodDelete, s.key(name), nil, nil, emptySHA)
	if err != nil {
		return err
	}
	resp, err := s.do(req, http.StatusNoContent, http.StatusOK)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

type listResult struct {
	Contents []struct {
		Key          string    `xml:"Key"`
		LastModified time.Time `xml:"LastModified"`
	} `xml:"Contents"`
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
}

func (s *S3Target) List(ctx context.Context) ([]Object, error) {
	var out []Object
	prefix := ""
	if s.Prefix != "" {
		prefix = s.Prefix + "/"
	}
	token := ""
	for page := 0; page < 10000; page++ {
		q := url.Values{"list-type": {"2"}, "prefix": {prefix + namePrefix}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		req, err := s.newReq(ctx, http.MethodGet, "", q, nil, emptySHA)
		if err != nil {
			return nil, err
		}
		resp, err := s.do(req, http.StatusOK)
		if err != nil {
			return nil, err
		}
		var lr listResult
		err = xml.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&lr)
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("backup: s3 list: %w", err)
		}
		for _, c := range lr.Contents {
			n := strings.TrimPrefix(c.Key, prefix)
			if ValidName(n) {
				out = append(out, Object{Name: n, ModTime: c.LastModified})
			}
		}
		if !lr.IsTruncated || lr.NextContinuationToken == "" {
			sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
			return out, nil
		}
		token = lr.NextContinuationToken
	}
	return nil, errors.New("backup: s3 list: too many pages")
}

// ---- SigV4 ----

const emptySHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func canonicalQuery(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vs := append([]string(nil), q[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			parts = append(parts, awsEscape(k)+"="+awsEscape(v))
		}
	}
	return strings.Join(parts, "&")
}

func awsEscape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(url.QueryEscape(s), "+", "%20"), "%7E", "~")
}

func hmacSHA(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// signV4 adds x-amz-date, x-amz-content-sha256 and Authorization to req,
// signing every header present at call time (plus host).
func signV4(req *http.Request, payloadHash, region, ak, sk, token string, now time.Time) {
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	day := now.Format("20060102")
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)
	if token != "" {
		req.Header.Set("x-amz-security-token", token)
	}
	hdrs := map[string]string{"host": req.URL.Host}
	for k, v := range req.Header {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "user-agent" || lk == "content-length" {
			continue
		}
		hdrs[lk] = strings.Join(strings.Fields(strings.Join(v, ",")), " ")
	}
	names := make([]string, 0, len(hdrs))
	for k := range hdrs {
		names = append(names, k)
	}
	sort.Strings(names)
	var ch bytes.Buffer
	for _, k := range names {
		ch.WriteString(k + ":" + hdrs[k] + "\n")
	}
	signed := strings.Join(names, ";")
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	creq := strings.Join([]string{req.Method, path, req.URL.RawQuery, ch.String(), signed, payloadHash}, "\n")
	scope := day + "/" + region + "/s3/aws4_request"
	sum := sha256.Sum256([]byte(creq))
	sts := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	k := hmacSHA([]byte("AWS4"+sk), day)
	k = hmacSHA(k, region)
	k = hmacSHA(k, "s3")
	k = hmacSHA(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA(k, sts))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+ak+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
}
