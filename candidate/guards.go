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

// codeName is a name as code writes it: `token`, `process.env.API_TOKEN`,
// `.Values.token`, `await getToken()`. It holds no string and no operator, so no
// default value (`${DB_PASSWORD:-…}`, `{{ default '…' .Values.token }}`).
const codeName = `(?:await )?[.$]?[A-Za-z_][A-Za-z0-9_]*(?:\??\.[A-Za-z_][A-Za-z0-9_]*)*(?:\(\))?!?`

// references is a value that is one reference and nothing more, beside the
// punctuation of the code around it. `{token}` and `<your token>` can be a
// password by chance, so they need a scheme word before them.
var references = regexp.MustCompile("^[=`]?[ \t]*(?:" +
	`(?i:bearer|basic|token|digest)[ \t]+(?:\{` + codeName + `\}|<[A-Za-z][A-Za-z0-9 _-]*>)|` +
	`(?:(?i:bearer|basic|token|digest)[ \t]+)?(?:\$\{` + codeName + `\}|\$?\{\{[ \t]*` + codeName + `[ \t]*\}\})` +
	")[\\s`\"'(){}\\[\\];,:]*$")

func onlyReference(v string) bool {
	return strings.ContainsAny(v, "<{") && references.MatchString(v)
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
	case "header-credential": // the scheme word may stand before the span
		before := strings.TrimRight(s[max(0, sp.a-maxSeparator):sp.a], " \t")
		word := len(before)
		for word > 0 && isASCIILetter(before[word-1]) {
			word--
		}
		return onlyReference(s[sp.a:sp.b]) || onlyReference(before[word:]+" "+s[sp.a:sp.b])
	case "json-secret-object":
		return onlyReference(s[sp.a:sp.b])
	case "json-secret-field", "env-secret-assignment", "cli-flag-secret":
		return onlyReference(s[sp.a:sp.b]) || handleAt(s, sp.a, sp.b)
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
