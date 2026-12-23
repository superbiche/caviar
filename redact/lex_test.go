// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// The regexes lex.go is written from: the patterns of the contract's
// reference module. Each lexer is compared with its regex on every short text
// over an alphabet that holds each character the pattern tells apart, and on
// longer random ones.
var (
	specBare      = regexp.MustCompile(`^[^` + wsChars + `'"\\]*`)
	specBareLine  = regexp.MustCompile(`^[^\r\n"'\\]*`)
	specSpace     = regexp.MustCompile(`^` + ws + `*`)
	specBlank     = regexp.MustCompile(`^[ \t]*`)
	specColon     = regexp.MustCompile(`^` + ws + `*:` + ws + `*`)
	specOpenQuote = regexp.MustCompile(`^(` + esc + `)"`)
	specString    = regexp.MustCompile(`^(?:[^"\\\x00-\x1f]|\\[^\x00-\x1f])*`)
	specBase64URL = regexp.MustCompile(`^[A-Za-z0-9_-]*`)
	specUserinfo  = regexp.MustCompile(`[:@/?#` + wsChars + `\\]`)
	specPassword  = regexp.MustCompile(`[@` + wsChars + `?#/"'\\]`)
	specMysql     = regexp.MustCompile(ws + `-p|\\{0,15}["']|[;|&` + "`" + `]|\\[nr]`)
	specAssign    = regexp.MustCompile(`^[A-Za-z0-9_ıİſK]*[ \t]*[=:][ \t]*`)
	specQuoteTail = regexp.MustCompile(`^` + esc + `"` + ws + `*:` + ws + `*`)
	specObject    = regexp.MustCompile(`^` + esc + `"` + ws + `*:` + ws + `*\{`)
)

func endOf(loc []int) int {
	if loc == nil {
		return -1
	}
	return loc[1]
}

func orEnd(loc []int, s string) int {
	if loc == nil {
		return len(s)
	}
	return loc[0]
}

func checkLexers(t *testing.T, s string) {
	t.Helper()
	quoteDepthEnd := func() string {
		if m := specOpenQuote.FindStringSubmatchIndex(s); m != nil {
			return fmt.Sprint(m[3]-m[2], m[1], true)
		}
		return fmt.Sprint(0, 0, false)
	}
	mysql := func() string {
		if m := specMysql.FindStringIndex(s); m != nil {
			return fmt.Sprint(m[0], m[1])
		}
		return fmt.Sprint(-1, -1)
	}
	for _, c := range []struct {
		name      string
		got, want any
	}{
		{"bareEnd", bareEnd(s, 0), endOf(specBare.FindStringIndex(s))},
		{"bareLineEnd", bareLineEnd(s, 0), endOf(specBareLine.FindStringIndex(s))},
		{"spaceEnd", spaceEnd(s, 0), endOf(specSpace.FindStringIndex(s))},
		{"blankEnd", blankEnd(s, 0), endOf(specBlank.FindStringIndex(s))},
		{"colonEnd", colonEnd(s, 0), endOf(specColon.FindStringIndex(s))},
		{"openQuote", fmt.Sprint(openQuote(s, 0)), quoteDepthEnd()},
		{"plainStringEnd", plainStringEnd(s, 0), endOf(specString.FindStringIndex(s))},
		{"base64URLEnd", base64URLEnd(s, 0), endOf(specBase64URL.FindStringIndex(s))},
		{"userinfo", scanTo(s, 0, userinfoStops), orEnd(specUserinfo.FindStringIndex(s), s)},
		{"password", scanTo(s, 0, passwordStops), orEnd(specPassword.FindStringIndex(s), s)},
		{"mysqlStop", fmt.Sprint(mysqlStop(s, 0, len(s))), mysql()},
		{"runTail", runTail{}.end(s, 0, &tailMemo{}), endOf(specAssign.FindStringIndex(s))},
		{"quoteTail", quoteTail{}.end(s, 0, nil), endOf(specQuoteTail.FindStringIndex(s))},
		{"quoteTail object", quoteTail{object: true}.end(s, 0, nil), endOf(specObject.FindStringIndex(s))},
	} {
		if fmt.Sprint(c.got) != fmt.Sprint(c.want) {
			t.Fatalf("%s(%q) = %v, its regex says %v", c.name, s, c.got, c.want)
		}
	}
}

func TestLexersMatchTheirRegex(t *testing.T) {
	alphabet := []string{"a", `"`, "'", `\`, " ", "\n", "\x01", "é", "\u00a0", ":", "-", "p", "n", ";", "@", "{", "=", "K", "\xff"}
	var walk func(prefix string, depth int)
	walk = func(prefix string, depth int) {
		checkLexers(t, prefix)
		if depth == 0 {
			return
		}
		for _, c := range alphabet {
			walk(prefix+c, depth-1)
		}
	}
	walk("", 4)
	// Runs at and around the bounds of the patterns (15 and 63 backslashes).
	for _, n := range []int{1, 14, 15, 16, 17, 62, 63, 64, 65, 130} {
		for _, tail := range []string{`"`, `'`, "n", "x", "", `" : {`, `":x`} {
			checkLexers(t, strings.Repeat(`\`, n)+tail)
			checkLexers(t, "a"+strings.Repeat(`\`, n)+tail)
		}
	}
	// Every byte, and every character of the first planes, on its own, after a
	// character and escaped: the classes agree beyond the alphabet above.
	for c := 0; c < 0x3100; c++ {
		one := string(rune(c))
		if c < 256 {
			checkLexers(t, "a"+string([]byte{byte(c)})+`b"`)
			checkLexers(t, `\`+string([]byte{byte(c)})+`b"`)
		}
		checkLexers(t, one)
		checkLexers(t, "a"+one+`b"`)
		checkLexers(t, `\`+one+`b"`)
	}
	rng := newTestRand(0x1e8)
	for i := 0; i < 60000; i++ {
		s := rng.text(alphabet, 5+i%60)
		checkLexers(t, s)
		limit := rng.intn(len(s) + 1) // mysqlStop reads its command only
		want := specMysql.FindStringIndex(s[:limit])
		if want == nil {
			want = []int{-1, -1}
		}
		if a, b := mysqlStop(s, 0, limit); a != want[0] || b != want[1] {
			t.Fatalf("mysqlStop(%q, limit %d) = %d %d, its regex says %v", s, limit, a, b, want)
		}
	}
}

// testRand is a small deterministic generator, so a failure is reproducible.
type testRand struct{ x uint32 }

func newTestRand(seed uint32) *testRand { return &testRand{seed} }

func (r *testRand) intn(n int) int {
	r.x = r.x*1664525 + 1013904223
	return int(r.x>>8) % n
}

func (r *testRand) text(pieces []string, n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString(pieces[r.intn(len(pieces))])
	}
	return b.String()
}
