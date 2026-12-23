// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

// Lexers of the small grammars every candidate runs through: a quote with its
// backslash run, a bare value, a string body, a delimiter with its blanks.
//
// Each one is the exact equivalent of a regex of the contract's reference
// module, written out because Go's regexp costs about a microsecond per
// attempt and an adversarial text asks tens of thousands of times. The regex
// is the specification: lex_test.go holds it and compares the two on random
// and exhaustive short texts. A policy pattern (what counts as a secret, a
// reference, code) stays a regex in redact.go and locate.go.

import (
	"strings"
	"unicode/utf8"
)

// byteSet is a set of ASCII bytes.
type byteSet [utf8.RuneSelf]bool

func bytesOf(chars string) *byteSet {
	set := new(byteSet)
	for i := 0; i < len(chars); i++ {
		set[chars[i]] = true
	}
	return set
}

const asciiSpaces = "\t\n\v\f\r \x1c\x1d\x1e\x1f" // the ASCII part of ws

var (
	bareStops     = bytesOf(asciiSpaces + `'"\`)
	bareLineStops = bytesOf("\r\n" + `"'\`)
	userinfoStops = bytesOf(asciiSpaces + `:@/?#\`)
	passwordStops = bytesOf(asciiSpaces + `@?#/"'\`)
)

// scanTo returns the first position in s[i:] that holds a byte of stops or a
// non-ASCII `\s` character, else len(s).
func scanTo(s string, i int, stops *byteSet) int {
	for i < len(s) {
		c := s[i]
		if c < utf8.RuneSelf {
			if stops[c] {
				return i
			}
			i++
			continue
		}
		r, w := utf8.DecodeRuneInString(s[i:])
		if isPySpace(r) {
			return i
		}
		i += w
	}
	return i
}

// bareEnd is the end of `[^\s'"\\]*` at i (P1 bare value).
func bareEnd(s string, i int) int { return scanTo(s, i, bareStops) }

// bareLineEnd is the end of `[^\r\n"'\\]*` at i (P1 bare header value).
func bareLineEnd(s string, i int) int {
	for i < len(s) && (s[i] >= utf8.RuneSelf || !bareLineStops[s[i]]) {
		i++
	}
	return i
}

// bareCodeEnd is bareLineEnd in inline code: the end of "[^\r\n\"'\\\\`]*" at i.
func bareCodeEnd(s string, i int) int {
	for i < len(s) && s[i] != '`' && (s[i] >= utf8.RuneSelf || !bareLineStops[s[i]]) {
		i++
	}
	return i
}

// spaceEnd is the end of `\s*` at i.
func spaceEnd(s string, i int) int {
	for i < len(s) {
		if c := s[i]; c < utf8.RuneSelf {
			if !isPySpace(rune(c)) {
				return i
			}
			i++
			continue
		}
		r, w := utf8.DecodeRuneInString(s[i:])
		if !isPySpace(r) {
			return i
		}
		i += w
	}
	return i
}

// blankEnd is the end of `[ \t]*` at i.
func blankEnd(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

// colonEnd is the end of `\s*:\s*` at i, or -1.
func colonEnd(s string, i int) int {
	i = spaceEnd(s, i)
	if i >= len(s) || s[i] != ':' {
		return -1
	}
	return spaceEnd(s, i+1)
}

// openQuote is `\\{0,63}"` at i: the escape depth of the quote and the
// position after it; ok is false when a longer run or another character is
// there.
func openQuote(s string, i int) (depth, end int, ok bool) {
	j := i
	for j < len(s) && s[j] == '\\' && j-i <= MaxEscapeBackslashes {
		j++
	}
	if j-i > MaxEscapeBackslashes || j >= len(s) || s[j] != '"' {
		return 0, 0, false
	}
	return j - i, j + 1, true
}

// plainStringEnd scans the body of a depth-0 string from i (after its quote):
// `(?:[^"\\\x00-\x1f]|\\[^\x00-\x1f])*`. It returns where the body stops: at
// the closing quote, at a control character, at a backslash that escapes a
// control character or nothing, or at the end.
func plainStringEnd(s string, i int) int {
	for i < len(s) {
		c := s[i]
		if c == '"' || c < 0x20 {
			return i
		}
		if c == '\\' {
			if i+1 >= len(s) || s[i+1] < 0x20 {
				return i
			}
			i++ // the escaped character; a multi-byte one goes on as ordinary bytes
		}
		i++
	}
	return i
}

// base64URLEnd is the end of `[A-Za-z0-9_-]*` at i.
func base64URLEnd(s string, i int) int {
	for i < len(s) && cliGlue(s[i]) {
		i++
	}
	return i
}

// mysqlStop is the leftmost match of
// `\s-p|\\{0,15}["']|[;|&` + "`" + `]|\\[nr]` in s[i:limit], or -1s.
func mysqlStop(s string, i, limit int) (int, int) {
	s = s[:min(limit, len(s))]
	for i < len(s) {
		switch c := s[i]; c {
		case ';', '|', '&', '`', '"', '\'':
			return i, i + 1
		case '\\':
			j := i + 1
			for j < len(s) && s[j] == '\\' {
				j++
			}
			if j < len(s) && (s[j] == '"' || s[j] == '\'') {
				return max(i, j-15), j + 1
			}
			if j < len(s) && (s[j] == 'n' || s[j] == 'r') {
				return j - 1, j + 1
			}
			i = j
		default:
			w := 1
			if c >= utf8.RuneSelf {
				var r rune
				if r, w = utf8.DecodeRuneInString(s[i:]); !isPySpace(r) {
					i += w
					continue
				}
			} else if !isPySpace(rune(c)) {
				i++
				continue
			}
			if strings.HasPrefix(s[i+w:], "-p") {
				return i, i + w + 2
			}
			i += w
		}
	}
	return -1, -1
}
