// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

// Profile full-2, part 3: what the redact-v8 rows mask and full-2 leaves
// readable.
//
// On real command outputs, most of the markers full-1 adds to fast-1 are on
// values written in code (`Authorization: Bearer ${token}`) and on document
// handles (a UUID under the bare key `secret`). Neither is a credential, nor is
// the cursor of a list (`nextPageToken`) or a CSRF token. A tool that loses a
// handle or a cursor cannot make its next call.

import (
	"regexp"
	"strings"
)

// reference is a part of a value that names something instead of being it: each
// group is the name of one form. The forms after the third can be a credential
// by chance (`$` and braces are common in passwords), see shortReference.
var reference = regexp.MustCompile(`\$\{([^{}]*)\}|\$\(([^()]*)\)|\{\{([^{}]*)\}\}|(?:^|[\s"'=:(` + "`" + `])(?:\$([A-Za-z_][A-Za-z0-9_]*)|<([A-Za-z][^<>]*)>|\{([A-Za-z_][A-Za-z0-9_.\[\]'"()]*)\}|(%[sv]))`)

const (
	longForms    = 3                   // the groups of `${…}`, `$(…)` and `{{…}}`
	referenceEnd = " \t\r\n\"'`)},;\\" // what may follow a short form
	plainLimit   = Floor - 1           // what may stand beside the references: less than any credential
)

var (
	schemeWord = regexp.MustCompile(`^(?i:bearer|basic|token|digest)[ \t]`) // no part of the credential after it
	secretWord = regexp.MustCompile(`(?i)pass|pwd|token|key|secret|cred|auth|jwt|session|cookie|^%`)
)

// onlyReferences reports a value made of references: what stands beside them is
// shorter than the shortest credential the engine redacts.
func onlyReferences(v string) bool {
	if !strings.ContainsAny(v, "$<{%") {
		return false
	}
	if len(v) > 1 && v[0] == '`' { // a header value runs to the end of the line: read the template literal, then the code after it
		if end := strings.IndexByte(v[1:], '`') + 1; end > 0 {
			if !plainCode(v[end+1:]) {
				return false
			}
			v = v[1:end]
		}
	}
	at, beside := len(schemeWord.FindString(v)), 0
	refs := reference.FindAllStringSubmatchIndex(v, -1)
	for _, m := range refs {
		for g := 1; 2*g < len(m); g++ {
			if a, b := m[2*g], m[2*g+1]; a >= 0 && !referenceName(v[a:b], g) || a >= 0 && g > longForms && !shortReference(v, a, b, m[1]) {
				return false
			}
		}
		beside += visible(v[min(at, m[0]):m[0]])
		at = m[1]
	}
	return refs != nil && beside+visible(v[at:]) <= plainLimit
}

// shortReference reports that a `$name`, `<name>`, `{name}` or `%s` that ends at
// end is one: it names a credential, and nothing is glued to it.
func shortReference(v string, a, b, end int) bool {
	return secretWord.MatchString(v[a:b]) && (end == len(v) || strings.IndexByte(referenceEnd, v[end]) >= 0)
}

// visible counts the characters of a text that are neither blanks nor quotes.
func visible(s string) int {
	n := 0
	for _, r := range s {
		if !isPySpace(r) && r != '"' && r != '\'' && r != '`' {
			n++
		}
	}
	return n
}

// plainWord is a word as code writes it, with at most two digits at its end:
// `token2`, `TOKEN`, `apiToken`.
var plainWord = regexp.MustCompile(`^(?:[A-Za-z]?[a-z]*(?:[A-Z][a-z]{2,})*|[A-Z]+)[0-9]{0,2}$|^[0-9]{1,4}$`)

// plainCode reports the end of a line of code: closing punctuation, then words.
func plainCode(s string) bool {
	return s == "" || strings.IndexByte(" \t,;)}]", s[0]) >= 0 && plainRuns(s)
}

// plainRuns reports a text whose runs of letters and digits are plain words of
// at most 20 characters.
func plainRuns(s string) bool {
	for i := 0; i < len(s); i++ {
		j := i
		for j < len(s) && isAlnum(s[j]) {
			j++
		}
		if j-i > 20 || !plainWord.MatchString(s[i:j]) {
			return false
		}
		i = j
	}
	return true
}

// referenceName reports the name of a reference of form g: words of at most 20
// letters, and no operator, since what follows one is a default value
// (`${DB_PASSWORD:-…}`, `{{ a | default('…') }}`).
func referenceName(name string, g int) bool {
	if strings.ContainsAny(name, ":=|?+,") || g == 1 && strings.Contains(name, "-") {
		return false
	}
	return plainRuns(name)
}

// The names of a list cursor and of a CSRF token, whole: one more word names a
// credential (`FACEBOOK_PAGE_TOKEN`, `CSRF_SECRET_TOKEN`).
var (
	cursorName = regexp.MustCompile(`^(?:(?:next|page|continuation|cursor|starting)_)+(?:sync_)?token$`)
	csrfName   = regexp.MustCompile(`^(?:x_)?[cx]srf_?(?:middleware_?)?token$`)
)

// handle reports a value whose name says that it is no credential: a cursor, a
// CSRF token, which is worth nothing without its session, or the UUID that
// names a document under the bare key `secret`. A setting (`PAGE_TOKEN`) is
// never a cursor.
func handle(name, v string) bool {
	if len(name) > maxName {
		return false
	}
	n := normalName(name)
	if n == "secret" {
		return uuidValue.MatchString(v)
	}
	return csrfName.MatchString(n) || cursorName.MatchString(n) && !upperName(name)
}

// handleAt is handle for the value s[a:b] and the name before it. In
// `name:value` the name is a user and the value its password.
func handleAt(s string, a, b int) bool {
	name, sep := nameBefore(s, a)
	return sep != ":" && handle(name, s[a:b])
}

// guarded reports a span of a redact-v8 row that full-2 leaves readable.
func guarded(s string, sp span) bool {
	switch sp.rule {
	case "header-credential", "json-secret-object":
		return onlyReferences(s[sp.a:sp.b])
	case "json-secret-field", "env-secret-assignment", "cli-flag-secret":
		return onlyReferences(s[sp.a:sp.b]) || handleAt(s, sp.a, sp.b)
	}
	return false
}

const maxSeparator = 24 // the quotes, blanks and signs between a name and its value

// nameBefore is the identifier before the value at a, and what separates them.
func nameBefore(s string, a int) (name, sep string) {
	e := a
	for e > 0 && a-e < maxSeparator && !nameByte(s[e-1]) {
		e--
	}
	st := e
	for st > 0 && e-st <= maxName && nameByte(s[st-1]) {
		st--
	}
	return strings.TrimLeft(s[st:e], "-"), s[e:a]
}

// keepSecrets drops the guarded spans.
func keepSecrets(s string, spans []span) []span {
	kept := spans[:0]
	for _, sp := range spans {
		if !guarded(s, sp) {
			kept = append(kept, sp)
		}
	}
	return kept
}
