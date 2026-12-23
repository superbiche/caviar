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
// by chance (an ODBC password is written `{…}`) and need a boundary before them.
var reference = regexp.MustCompile(`\$\{([^{}]*)\}|\$\(([^()]*)\)|\{\{([^{}]*)\}\}|(?:^|[\s"'=:(` + "`" + `])(?:\$([A-Za-z_][A-Za-z0-9_]*)|<([A-Za-z][^<>]*)>|\{([A-Za-z_][A-Za-z0-9_.\[\]'"()]*)\}|%s|%v)`)

// referenceName reports the name of a reference: words, and no operator, since
// what follows one is a default value (`${DB_PASSWORD:-…}`, `{{ a | default('…') }}`).
func referenceName(name string, shell bool) bool {
	return !strings.ContainsAny(name, ":=|?+,") && !(shell && strings.Contains(name, "-")) && plainWords(name, true)
}

// onlyReferences reports a value made of references and plain words.
func onlyReferences(v string) bool {
	if !strings.ContainsAny(v, "$<{%") {
		return false
	}
	refs := reference.FindAllStringSubmatchIndex(v, -1)
	if refs == nil {
		return false
	}
	at := 0
	for _, m := range refs {
		for g := 2; g < len(m); g += 2 {
			if m[g] >= 0 && !referenceName(v[m[g]:m[g+1]], g == 2) {
				return false
			}
		}
		if !plainWords(v[at:m[0]], false) {
			return false
		}
		at = m[1]
	}
	return plainWords(v[at:], false)
}

// plainWord is a word as text and code write it: `token`, `TOKEN`, `apiToken`.
var plainWord = regexp.MustCompile(`^(?:[A-Za-z]?[a-z]*(?:[A-Z][a-z]{2,})*|[A-Z]+)$`)

// plainWords reports a text whose runs of letters and digits are words of at
// most 20 letters or numbers of at most 4 digits. In a name, a word may end in
// two digits (`token2`).
func plainWords(s string, name bool) bool {
	for i := 0; i < len(s); i++ {
		j := i
		for j < len(s) && isAlnum(s[j]) {
			j++
		}
		word := strings.TrimRight(s[i:j], "0123456789")
		digits := j - i - len(word)
		if len(word) > 20 || digits > 4 || word != "" && digits > 0 && !(name && digits <= 2) || !plainWord.MatchString(word) {
			return false
		}
		i = j
	}
	return true
}

// cursorNames are the words before `token` that make it a position in a list.
var cursorNames = []string{"next", "page", "continuation", "cursor", "sync", "starting"}

// handle reports a value whose name says that it is no credential: a cursor, a
// CSRF token, which is worth nothing without its session, or the UUID that
// names a document under the bare key `secret`.
func handle(name, v string) bool {
	if len(name) > maxName {
		return false
	}
	n := normalName(name)
	if n == "secret" {
		return uuidValue.MatchString(v)
	}
	return strings.HasSuffix(n, "token") && (strings.Contains(n, "csrf") || strings.Contains(n, "xsrf")) ||
		endsWithWord(n, "token") && len(n) > 6 && hasEnding(n[:len(n)-6], cursorNames)
}

// guarded reports a span of a redact-v8 row that full-2 leaves readable.
func guarded(s string, sp span) bool {
	switch sp.rule {
	case "header-credential", "json-secret-object":
		return onlyReferences(s[sp.a:sp.b])
	case "json-secret-field", "env-secret-assignment", "cli-flag-secret":
		return onlyReferences(s[sp.a:sp.b]) || handle(nameBefore(s, sp.a), s[sp.a:sp.b])
	}
	return false
}

const maxSeparator = 24 // the quotes, blanks and signs between a name and its value

// nameBefore is the identifier before the value at a.
func nameBefore(s string, a int) string {
	e := a
	for e > 0 && a-e < maxSeparator && !nameByte(s[e-1]) {
		e--
	}
	st := e
	for st > 0 && e-st <= maxName && nameByte(s[st-1]) {
		st--
	}
	return strings.TrimLeft(s[st:e], "-")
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
