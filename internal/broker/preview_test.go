// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

const canary = "CANARY-example-secret"

func preview(t testing.TB, ct, body string) string {
	t.Helper()
	r := httptest.NewRequest("POST", "/", strings.NewReader(body))
	if ct != "" {
		r.Header.Set("Content-Type", ct)
	}
	fwd, pv, sum, n, err := peekBody(r)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte(body))
	if got, _ := io.ReadAll(fwd); string(got) != body || n != len(body) || sum != hex.EncodeToString(want[:]) {
		t.Fatal("hash, length and forwarded body must cover the original body")
	}
	if !utf8.ValidString(pv) || len(pv) > previewMax+len("…") {
		t.Fatalf("preview not bounded UTF-8 (%d bytes)", len(pv))
	}
	return pv
}

const (
	ctJSON = "application/json"
	ctForm = "application/x-www-form-urlencoded"
)

// F-12: nothing of a sensitive value may show, wherever the 512-byte cut falls.
func TestPreviewMasksAcrossTheCut(t *testing.T) {
	val := canary + strings.Repeat("9", 40)
	for pad := previewMax - 90; pad < previewMax+5; pad++ {
		p := strings.Repeat("x", pad)
		for ct, body := range map[string]string{
			ctJSON:       `{"n":"` + p + `","password":"` + val + `","z":1}`,
			"":           `{"n":"` + p + `","password":"` + val + `","z":1}`,
			ctForm:       `n=` + p + `&password=` + val + `&z=1`,
			"text/plain": p + ` password: ` + val,
		} {
			if pv := preview(t, ct, body); strings.Contains(pv, "CANARY") || strings.Contains(pv, `"CA`) || strings.Contains(pv, "=CA") {
				t.Fatalf("%q pad %d: %q", ct, pad, pv[pad:])
			}
		}
	}
}

func TestPreviewMasking(t *testing.T) {
	for _, tc := range []struct{ name, ct, body, want string }{
		{"string", ctJSON, `{"name":"x","password":"CANARY"}`, `{"name":"x","password":"***"}`},
		{"number", ctJSON, `{"api_key": 12345, "n": 7}`, `{"api_key": "***", "n": 7}`},
		{"array", ctJSON, `{"tokens":["CANARY",{"a":"CANARY]"}],"n":[1,"ok"]}`, `{"tokens":"***","n":[1,"ok"]}`},
		{"object", ctJSON, `{"credentials":{"user":"CANARY","p":"}CANARY"},"n":null}`, `{"credentials":"***","n":null}`},
		{"nested", ctJSON, `[{"a":{"clientSecret":"CANARY"}},true]`, `[{"a":{"clientSecret":"***"}},true]`},
		{"escaped name", ctJSON, `{"pa\u0073sword":"CANARY"}`, `{"pa\u0073sword":"***"}`},
		{"escaped quote", ctJSON, `{"password":"a\"CANARY","n":1}`, `{"password":"***","n":1}`},
		{"embedded document", ctJSON, `{"payload":"{\"password\":\"CANARY\"}"}`, `{"payload":"***"}`},
		{"word in a value", ctJSON, `{"title":"Fix token refresh"}`, `{"title":"Fix token refresh"}`},
		{"ndjson", "application/x-ndjson", "{\"token\":\"CANARY\"}\n{\"n\":1}\n", "{\"token\":\"***\"}\n{\"n\":1}\n"},
		{"unterminated", ctJSON, `{"password":"CANARY`, "[unparseable JSON body, 19 bytes]"},
		{"not json", ctJSON, `password=CANARY`, "[unparseable JSON body, 15 bytes]"},
		{"unterminated, no type", "", `{"password":"CANARY`, "[unparseable JSON body, 19 bytes]"},
		{"form", ctForm, "user=x&password=CANARY&n=1", "user=x&password=***&n=1"},
		{"form percent name", ctForm, "p%61ssword=CANARY&user%5BapiKey%5D=CANARY", "p%61ssword=***&user%5BapiKey%5D=***"},
		{"form plus in name", ctForm, "api+key=CANARY", "api+key=***"},
		{"form raw ampersand", ctForm, "password=ab&CANARY&n=1", "password=***&***&n=1"},
		{"form raw semicolon", ctForm, "password=ab;CANARY", "password=***"},
		{"form semicolon separator", ctForm, "a=1;password=CANARY", "a=1;password=***"},
		{"form bad escape", ctForm, "pass%zzword=CANARY&n=1", "***&n=1"},
		{"form embedded document", ctForm, "payload=%7B%22password%22%3A%22CANARY%22%7D", "payload=***"},
		{"form, no type", "", "a=1&p%61ssword=CANARY", "a=1&p%61ssword=***"},
		{"json as form", ctForm, `{"pa\u0073sword":"CA=NARY"}`, "***"},
		{"both types", ctForm + ", " + ctJSON, `{"a":"CANARY"}`, "[body with conflicting content types, 14 bytes]"},
		{"text", "text/plain", "hello there", "hello there"},
		{"text with a secret", "text/plain", "user: x\npassword: CANARY", "user: x\npassword***"},
		{"utf-16", ctJSON, "{\x00\"\x00t\x00", "[binary body, 6 bytes]"},
		{"empty", ctJSON, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := preview(t, tc.ct, tc.body); got != tc.want {
				t.Fatalf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

// Bodies reach 10 MiB, so masking has to stay linear.
func TestPreviewLargeBodiesStayFast(t *testing.T) {
	const n = 2 << 20 // anything quadratic would take hours
	for name, tc := range map[string][2]string{
		"long secret":     {ctJSON, `{"password":"` + strings.Repeat("a", n) + `"}`},
		"long string":     {ctJSON, `{"n":"` + strings.Repeat("token ", n/6) + `"}`},
		"many documents":  {ctJSON, strings.Repeat(`{} `, n/3)},
		"many quotes":     {ctJSON, `{"password":` + strings.Repeat(`"\"`, n/3)},
		"deep nesting":    {ctJSON, strings.Repeat(`[`, n)},
		"long form name":  {ctForm, strings.Repeat("a%", n/2)},
		"many form pairs": {ctForm, strings.Repeat("&", n)},
		"form semicolons": {ctForm, strings.Repeat(";", n)},
		"long text":       {"", strings.Repeat("pass ", n/5)},
	} {
		start := time.Now()
		preview(t, tc[0], tc[1])
		if d := time.Since(start); d > 20*time.Second { // generous: -race on a small host
			t.Errorf("%s took %v", name, d)
		} else {
			t.Logf("%s: %v", name, d)
		}
	}
}

func FuzzPreviewNeverShowsSensitiveValue(f *testing.F) {
	f.Add("a", 500, false)
	f.Add(`q"\`, 505, true)
	f.Fuzz(func(t *testing.T, pad string, n int, form bool) {
		if n < 0 || n > 600 || strings.Contains(pad, "CANARY") {
			return
		}
		fill := strings.Repeat("x", n)
		if form {
			preview2 := preview(t, ctForm, pad+"="+fill+"&password="+canary)
			if strings.Contains(preview2, "CANARY") {
				t.Fatalf("%q", preview2)
			}
			return
		}
		pv := preview(t, ctJSON, `{"`+pad+`":"`+fill+`","password":"`+canary+`"}`)
		if strings.Contains(pv, "CANARY") {
			t.Fatalf("%q", pv)
		}
	})
}
