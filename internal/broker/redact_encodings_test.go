// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

package broker

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// Obviously fake secrets covering every character that is special to one of
// the supported encodings.
var encSecrets = map[string]string{
	"token":     "fake-secret/abc+def=ghi",
	"specials":  "fake&x\"y'<z>\\q%41r/+=",
	"escapeish": `\n\\u0041&amp;%25&#43;\`,
	"utf8":      "fäke-€-😀-sécret",
	"control":   "fake\tsec\nret\r\b\f/x",
	"latin1":    "\u00c3fake\u00c3\u0083",
	"binary":    "fake\xff\xfe\x80secret",
}

type runeEnc func(i int, r rune, raw string) string

// encodeRunes applies f to every rune (invalid bytes are passed as runes of
// their own value, the way a Latin-1 decoder sees them).
func encodeRunes(s string, f runeEnc) string {
	var b strings.Builder
	for i, n := 0, 0; i < len(s); n++ {
		r, w := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && w == 1 {
			r = rune(s[i])
		}
		b.WriteString(f(n, r, s[i:i+w]))
		i += w
	}
	return b.String()
}

func jsonU(format string) runeEnc {
	return func(_ int, r rune, _ string) string {
		if r > 0xffff {
			hi, lo := utf16.EncodeRune(r)
			return fmt.Sprintf(format+format, hi, lo)
		}
		return fmt.Sprintf(format, r)
	}
}

func verb(format string) runeEnc {
	return func(_ int, r rune, _ string) string { return fmt.Sprintf(format, r) }
}

var (
	uLower = jsonU(`\u%04x`)
	uUpper = jsonU(`\u%04X`)
	short  = map[rune]string{'/': `\/`, '"': `\"`, '\\': `\\`, '\n': `\n`, '\t': `\t`, '\r': `\r`, '\b': `\b`, '\f': `\f`}
	named  = map[rune]string{'&': "&amp;", '<': "&lt;", '>': "&gt;", '"': "&quot;", '\'': "&apos;", '+': "&plus;", '/': "&sol;", '=': "&equals;"}
)

func pick(encs ...runeEnc) runeEnc {
	return func(i int, r rune, raw string) string { return encs[i%len(encs)](i, r, raw) }
}

func rawEnc(_ int, _ rune, raw string) string { return raw }

func table(m map[rune]string, other runeEnc) runeEnc {
	return func(i int, r rune, raw string) string {
		if s, ok := m[r]; ok {
			return s
		}
		return other(i, r, raw)
	}
}

func percent(_ int, _ rune, raw string) string {
	var b strings.Builder
	for i := range len(raw) {
		fmt.Fprintf(&b, "%%%02X", raw[i])
	}
	return b.String()
}

var textEncodings = map[string]runeEnc{
	"raw":               rawEnc,
	"json-u-lower":      uLower,
	"json-u-upper":      uUpper,
	"json-u-mixed-case": pick(uLower, uUpper),
	"json-u-subset":     table(map[rune]string{'\\': `\\`}, pick(rawEnc, uLower, rawEnc, uUpper, uLower)),
	"json-short":        table(short, rawEnc),
	"json-short-and-u":  table(short, pick(uUpper, rawEnc, uLower)),
	"html-dec":          verb("&#%d;"),
	"html-hex-lower":    verb("&#x%x;"),
	"html-hex-upper":    verb("&#X%X;"),
	"html-hex-mixed":    pick(verb("&#x%X;"), verb("&#X%x;")),
	"html-dec-zeros":    verb("&#%08d;"),
	"html-hex-zeros":    verb("&#x%08X;"),
	"html-named":        table(named, rawEnc),
	"html-named-mixed":  table(named, pick(rawEnc, verb("&#%03d;"), verb("&#x%04x;"))),
	"percent-and-json":  pick(percent, uLower, rawEnc),
	"everything":        pick(rawEnc, uLower, verb("&#%d;"), percent, verb("&#X%05x;"), uUpper),
}

// checkSplits asserts that in is redacted to want as a whole, for every single
// split point and for one-byte Writes.
func checkSplits(t *testing.T, r *Redactor, in, want string) {
	t.Helper()
	if got := r.String(in); got != want {
		t.Fatalf("whole buffer: %q\n got %q\nwant %q", in, got, want)
	}
	for i := 0; i <= len(in); i++ {
		if got := streamChunks(t, r, in[:i], in[i:]); got != want {
			t.Fatalf("split at %d of %q\n got %q\nwant %q", i, in, got, want)
		}
	}
	if got := streamChunks(t, r, strings.Split(in, "")...); got != want {
		t.Fatalf("rune-wise %q\n got %q\nwant %q", in, got, want)
	}
	if got := streamBytewise(t, r, in); got != want {
		t.Fatalf("byte-wise %q\n got %q\nwant %q", in, got, want)
	}
}

func streamChunks(t *testing.T, r *Redactor, chunks ...string) string {
	t.Helper()
	var out bytes.Buffer
	w := r.NewWriter(&out)
	for _, c := range chunks {
		if n, err := w.Write([]byte(c)); n != len(c) || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if w.Written() != int64(out.Len()) {
		t.Fatalf("Written = %d, want %d", w.Written(), out.Len())
	}
	return out.String()
}

func streamBytewise(t *testing.T, r *Redactor, in string) string {
	t.Helper()
	chunks := make([]string, len(in))
	for i := range len(in) {
		chunks[i] = in[i : i+1]
	}
	return streamChunks(t, r, chunks...)
}

func TestRedactorEscapedEncodings(t *testing.T) {
	for sname, sec := range encSecrets {
		r := NewRedactor([]byte(sec))
		for ename, enc := range textEncodings {
			t.Run(sname+"/"+ename, func(t *testing.T) {
				e := encodeRunes(sec, enc)
				checkSplits(t, r, `{"k":"`+e+`","l":[`+e+`]} `, `{"k":"`+Marker+`","l":[`+Marker+`]} `)
			})
		}
	}
}

// Any subset of characters may be escaped, in any of the forms.
func TestRedactorEverySubsetEscaped(t *testing.T) {
	const sec = `f+\/&"%é`
	r := NewRedactor([]byte(sec))
	n := utf8.RuneCountInString(sec)
	for name, enc := range map[string]runeEnc{"u": uUpper, "short": table(short, uLower), "html": table(named, verb("&#x%x;")), "dec": verb("&#%d;")} {
		for mask := range 1 << n {
			e := encodeRunes(sec, func(i int, c rune, raw string) string {
				if mask>>i&1 == 1 {
					return enc(i, c, raw)
				}
				return raw
			})
			in, want := "<"+e+">", "<"+Marker+">"
			if got := r.String(in); got != want {
				t.Fatalf("%s mask %b: %q -> %q", name, mask, in, got)
			}
			if got := streamBytewise(t, r, in); got != want {
				t.Fatalf("%s mask %b byte-wise: %q -> %q", name, mask, in, got)
			}
		}
	}
}

// A UTF-8 secret decoded as Latin-1 (as header values often are) and then
// escaped has one escape per byte.
func TestRedactorLatin1Escapes(t *testing.T) {
	sec := encSecrets["utf8"]
	r := NewRedactor([]byte(sec))
	for _, format := range []string{`\u%04x`, "&#%d;", "&#x%X;"} {
		var b strings.Builder
		for i := range len(sec) {
			fmt.Fprintf(&b, format, sec[i])
		}
		checkSplits(t, r, "["+b.String()+"]", "["+Marker+"]")
	}
}

func wrapText(s string, width int, br string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += width {
		if i > 0 {
			b.WriteString(br)
		}
		b.WriteString(s[i:min(i+width, len(s))])
	}
	return b.String()
}

func TestRedactorEscapedAndWrappedBase64(t *testing.T) {
	// Bytes chosen so that std base64 contains '+' and '/' at all alignments.
	sec := "fake>>>???~~~\xfb\xef\xbe\xff\xffsecret>>>???"
	r := NewRedactor([]byte(sec))
	escapes := map[string]*strings.Replacer{
		"none":        strings.NewReplacer(),
		"json-php":    strings.NewReplacer("/", `\/`),
		"json-u":      strings.NewReplacer("+", `\u002b`, "/", `\u002F`, "=", `\u003d`, "-", `\u002d`, "_", `\u005F`),
		"percent":     strings.NewReplacer("+", "%2B", "/", "%2f", "=", "%3D"),
		"html-dec":    strings.NewReplacer("+", "&#43;", "/", "&#047;", "=", "&#61;"),
		"html-hex":    strings.NewReplacer("+", "&#x2B;", "/", "&#X2f;", "=", "&#x3d;"),
		"html-named":  strings.NewReplacer("+", "&plus;", "/", "&sol;", "=", "&equals;"),
		"letters-too": strings.NewReplacer("Z", `\u005a`, "/", "%2F", "+", "&#43;", "P", "&#80;"),
	}
	unescape := strings.NewReplacer(`\/`, "/", `\u002b`, "+", `\u002F`, "/", `\u003d`, "=", `\u002d`, "-", `\u005F`, "_",
		"%2B", "+", "%2f", "/", "%2F", "/", "%3D", "=", "&#43;", "+", "&#047;", "/", "&#61;", "=", "&#x2B;", "+", "&#X2f;", "/",
		"&#x3d;", "=", "&plus;", "+", "&sol;", "/", "&equals;", "=", `\u005a`, "Z", "&#80;", "P",
		"\r\n", "", "\n", "", `\r\n`, "", `\n`, "")
	for cname, codec := range map[string]*base64.Encoding{"std": base64.StdEncoding, "url": base64.URLEncoding, "rawstd": base64.RawStdEncoding} {
		for off := range 3 {
			blob := codec.EncodeToString([]byte("user:"[:off] + sec + ":x"))
			want := r.String(blob)
			if strings.Count(want, Marker) != 1 || len(want) > len(Marker)+10 {
				t.Fatalf("plain base64 baseline: %q", want)
			}
			for ename, esc := range escapes {
				for _, width := range []int{1, 3, 7, 19, 1000} {
					for _, br := range []string{"\n", "\r\n", `\n`, `\r\n`} {
						lines := strings.Split(wrapText(blob, width, "\n"), "\n")
						for i := range lines {
							lines[i] = esc.Replace(lines[i])
						}
						in := strings.Join(lines, br)
						got := r.String(in)
						if u := unescape.Replace(got); u != want {
							t.Fatalf("%s/%s off=%d width=%d br=%q: %q -> %q, want %q", cname, ename, off, width, br, in, got, want)
						}
						if width == 7 || width == 1000 {
							checkSplits(t, r, in, got)
						} else if s := streamBytewise(t, r, in); s != got {
							t.Fatalf("byte-wise %q: %q want %q", in, s, got)
						}
					}
				}
			}
		}
	}
}

func TestRedactorEncodingNearMisses(t *testing.T) {
	const sec = "fake+secret/key"
	r := NewRedactor([]byte(sec))
	b64 := base64.RawStdEncoding.EncodeToString([]byte(sec))
	for _, in := range []string{
		`fake\u002csecret/key`,       // other character
		`fake\u002xsecret/key`,       // bad hex
		`fake\u02bsecret/key`,        // short escape
		`fake\U002bsecret/key`,       // not JSON
		`fake\+secret/key`,           // not a JSON escape
		`fake+secret\\/key`,          // escaped backslash, then slash
		`fake\ud800\u002bsecret/key`, // stray surrogate
		"fake&#43secret/key",         // no semicolon
		"fake&#000000043;secret/key", // more than 8 digits
		"fake&#x00000002b;secret/key",
		"fake&#x;secret/key",
		"fake&#;secret/key",
		"fake&PLUS;secret/key",
		"fake&plus secret/key",
		"fake&amp;secret/key",
		"fake%2secret/key",
		"fake\n+secret/key", // line breaks are only skipped inside base64
		`fake\n+secret/key`,
		b64[:5] + "\n\n" + b64[5:], // blank line
		b64[:5] + `\n\n` + b64[5:],
		b64[:5] + "\r" + b64[5:],
		b64[:5] + " " + b64[5:],
		b64[:5] + "\n ",
		`\\\\\\`, "&&&&&#&#x&#0", "%%%%2%", `\u`, `\u0066`, "&#102;", `C:\fake\path & 100% "x" &lt;b&gt;`,
	} {
		checkSplits(t, r, in, in)
	}
	// A short secret is only ever matched raw or by its longer exact forms.
	checkSplits(t, NewRedactor([]byte("ab")), `a\u0062 &#97;b xaby`, `a\u0062 &#97;b x`+Marker+`y`)
}

// Random mixtures of all forms, for secrets where literal and escaped readings
// overlap, at random chunk boundaries.
func TestRedactorRandomMixtures(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	forms := []runeEnc{rawEnc, uLower, uUpper, percent, table(short, rawEnc), table(named, rawEnc), verb("&#%d;"), verb("&#x%06x;")}
	secs := []string{`\\\\\`, `\\n\u005c`, `%25%2525%`, `&amp;&#38;&`, `aaaaaaab`, `\\\/&%&%`}
	for _, s := range encSecrets {
		secs = append(secs, s)
	}
	for _, sec := range secs {
		r := NewRedactor([]byte(sec))
		for range 300 {
			e := encodeRunes(sec, func(i int, c rune, raw string) string { return forms[rng.Intn(len(forms))](i, c, raw) })
			in, want := "<"+e+">", "<"+Marker+">"
			if got := r.String(in); got != want {
				t.Fatalf("%q in %q -> %q", sec, in, got)
			}
			// Noise made of truncated encodings: streaming equals whole-buffer.
			noise := e[:rng.Intn(len(e)+1)] + e[rng.Intn(len(e)+1):] + e
			whole := r.String(noise)
			var chunks []string
			for rest := noise; rest != ""; {
				n := 1 + rng.Intn(min(len(rest), 9))
				chunks = append(chunks, rest[:n])
				rest = rest[n:]
			}
			if got := streamChunks(t, r, chunks...); got != whole {
				t.Fatalf("%q chunks %q\n got %q\nwant %q", sec, chunks, got, whole)
			}
		}
	}
}

// Events whose tail cannot start a match are forwarded by the same Write.
func TestRedactorDoesNotDelayEvents(t *testing.T) {
	r := NewRedactor([]byte(encSecrets["token"]))
	var out bytes.Buffer
	w := r.NewWriter(&out)
	var want strings.Builder
	for _, ev := range []string{
		"data: one\n\n", "data: a & b\n\n", `data: {"t":"50% \\ \n &amp; \u0041"}` + "\n\n", "data: f\r\n\r\n",
		"data: Z\n\n", "data: Zm\r\n\r\n", "data: fake\n\n", `data: \u0066\u0061` + "\n\n",
	} {
		want.WriteString(ev)
		if _, err := w.Write([]byte(ev)); err != nil {
			t.Fatal(err)
		}
		if out.String() != want.String() {
			t.Fatalf("event %q delayed: forwarded %q", ev, out.String())
		}
	}
	// ... while a tail that can start a match is held.
	for _, tail := range []string{`\`, `\u00`, "&", "&#x0", "%6", `\u0066ak`, "&#102;a", "fake-secret&sol"} {
		out.Reset()
		w := r.NewWriter(&out)
		_, _ = w.Write([]byte("x " + tail))
		if out.String() != "x " {
			t.Errorf("tail %q not held: %q", tail, out.String())
		}
		_ = w.Close()
		if out.String() != "x "+tail {
			t.Errorf("tail %q lost at Close: %q", tail, out.String())
		}
	}
}

func TestRedactorAdversarialInputBounded(t *testing.T) {
	const mib = 1 << 20
	sec := "fake-secret/abc+def=ghi&jkl"
	b64 := base64.StdEncoding.EncodeToString([]byte(sec))
	cases := []struct {
		name, sec, unit string
		size            int
	}{
		{"backslashes", sec, `\`, mib},
		{"ampersands", sec, "&", mib},
		{"percents", sec, "%", mib},
		{"entity zeros", sec, "&#0000000", mib},
		{"secret prefix", sec, sec[:len(sec)-1], mib},
		{"escaped prefix", sec, encodeRunes(sec[:len(sec)-1], uLower), mib},
		{"wrapped base64 prefix", sec, wrapText(b64[:len(b64)-5], 1, "\n"), mib},
		// A secret that overlaps itself costs up to its length per input byte, the
		// worst case; smaller inputs keep the -race run short.
		{"backslash secret", strings.Repeat(`\`, 31) + "x", `\`, mib / 8},
		{"periodic secret", strings.Repeat("a", 31) + "b", "a", mib / 8},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := []byte(strings.Repeat(c.unit, c.size/len(c.unit)+1)[:c.size])
			r := NewRedactor([]byte(c.sec))
			start := time.Now()
			if got := r.Bytes(in); !bytes.Equal(got, in) {
				t.Fatal("input without the secret was modified")
			}
			var out bytes.Buffer
			w := r.NewWriter(&out)
			maxHold := int64(0)
			for i := range in {
				_, _ = w.Write(in[i : i+1])
				maxHold = max(maxHold, int64(i+1)-w.Written())
			}
			_ = w.Close()
			if !bytes.Equal(out.Bytes(), in) {
				t.Fatal("streamed input without the secret was modified")
			}
			if limit := int64(64 * len(c.sec)); maxHold > limit {
				t.Errorf("held %d bytes, limit %d", maxHold, limit)
			}
			// Generous: this takes well under a second without -race.
			if d := time.Since(start); d > 30*time.Second {
				t.Errorf("took %v", d)
			} else {
				t.Logf("%v, max hold %d", d, maxHold)
			}
		})
	}
}
