// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

// What the rows that read a name leave readable, because it is no credential.
//
// A wrong mask has a cost: a tool that loses the cursor of a list, the handle
// of a document or the reason of an error cannot make its next call. So a value
// stays readable when its own form (a reference, a sentence) or the whole of
// its name (`nextPageToken`) says that it is no credential. A value that can be
// one by chance stays masked. The rows that know a token by its format never
// ask here: a GitHub token under `nextPageToken` is masked.

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// ------------------------------------------------------------------ references

const (
	// refName is a variable name as people write them: one number in a word at
	// most (`OAUTH2_TOKEN_1`). A random token has more.
	refWord = `[A-Za-z]+[0-9]{0,2}[A-Za-z]*`
	refName = `_*` + refWord + `(?:_+(?:` + refWord + `|[0-9]{1,3}))*_*`
	// codeName is a name as code writes it: `token`, `process.env.API_TOKEN`,
	// `.Values.token`, `await getToken()`. It holds no string and no operator, so
	// no default value (`${DB_PASSWORD:-…}`, `{{ default '…' .Values.token }}`).
	codeName = `(?:await )?[.$]?` + refName + `(?:\??\.` + refName + `)*(?:\(\))?!?`
	scheme   = `(?i:bearer|basic|token|digest)[ \t]+`
	callee   = `[A-Za-z_]+`
	codeArgs = `[A-Za-z_$.()\[\]{},:]*`
	noString = `[^{}()"'` + "`" + `\\]*` // nothing a literal could hide in
	template = `[a-z_ -]*(?:token|key|secret|passw|credential|your|name|value)[a-z_ -]*`
)

var (
	// references is a value that is one reference and nothing more, beside the
	// punctuation of the code around it. `{token}` and `<my token>` can be a
	// password by chance, so they need a scheme word before them; so does
	// `$TOKEN`, which no bearer or basic credential can contain.
	references = regexp.MustCompile("^[=`]?[ \\t]*(?:" +
		scheme + `(?:\{` + codeName + `\}|<[A-Za-z]{1,16}(?:[ _-]+[A-Za-z]{1,16}){0,7}[0-9]{0,2}>|\$` + refName + `)|` +
		`(?:` + scheme + `)?(?:\$\{` + codeName + `\}|\$?\{\{[ \t]*` + codeName + `[ \t]*\}\})` +
		")[\\s`\"'(){}\\[\\],;:]*$")

	// expansions is a shell expansion that holds no default value, or whose
	// default is one more variable: `${NAME:?not set}`, `${NAME%%,*}`,
	// `${(f)NAME}`, `$DIR/token`, `${TOKEN_FILE:-$HOME/.token}`.
	expansions = regexp.MustCompile(`^(?:` +
		`\$\{(?:\([A-Za-z]+\))?` + refName + `(?:\[[@*]\])?(?::?\?` + noString + `|:?-(?:\$` + refName + `(?:/[A-Za-z._-]*)*)?|[#%^,@][^A-Za-z0-9{}()"'` + "`" + `\\]*(?:\.[a-z]{1,5})?|:[0-9]+(?::[0-9]+)?)?\}|` +
		`\$(?:` + refName + `|\{` + refName + `\})(?:/[A-Za-z._-]*)+)$`)

	// elsewhere names the place that holds the value: `os.environ/API_KEY`,
	// `env:PGPASSWORD`.
	elsewhere = regexp.MustCompile(`^(?:os\.environ/|env://|env[:.])[A-Z_][A-Z0-9_]*$`)

	// placeholders is a bracketed word of a template: `<your-api-key>`,
	// `{password}`.
	placeholders = regexp.MustCompile(`(?i)^(?:<` + template + `>|\{` + template + `\})[,;]?$`)

	// patternsValue is a regular expression: a class with a range, repeated
	// (`gh[ps]_[A-Za-z0-9]{36}`).
	patternsValue = regexp.MustCompile(`\[[^\]\s]*[A-Za-z0-9]-[A-Za-z0-9][^\]\s]*\][+*{]`)

	// opened is the start of a reference that a blank cuts, in a value without
	// quotes: `${NAME:?not set}`, `$(vault kv get …)`, `<your api key>`.
	opened = regexp.MustCompile(`^(?:\$\{` + refName + `:?\?` + noString + `|\$\([a-z][a-z_./-]*[0-9]{0,3}[a-z_./-]*|(?i:<` + template + `))$`)

	// calls is code that computes the value, without quotes too:
	// `crypto.randomBytes(`, `z.string({`, `hashlib.sha256(password`. A function
	// without a dot is code when its call is empty or open (`getToken()`,
	// `hash(password,`): `horse(battery)` can be a password. A digit in an
	// argument, a string or an operator is not covered. `&logical.Credential{`
	// opens a literal of Go.
	calls = regexp.MustCompile(`^(?:` +
		callee + `(?:\??\.` + callee + `[0-9]{0,3})+\(` + codeArgs + `|` +
		`[&*]?` + callee + `(?:\.` + callee + `)+\{(?:` + callee + `:)?|` +
		`[A-Za-z_]{3,}\((?:` + codeArgs + `[,({\[]|\)[,;)]*)?|` +
		`[A-Za-z_.]{3,}\[\][;,]?)$`)
)

func onlyReference(v string) bool {
	return strings.ContainsAny(v, "<{$") && references.MatchString(v)
}

// reference reports a value that names a credential and does not hold it. The
// first byte says which forms to try: most values are none of them.
func reference(v string) bool {
	if v == "" {
		return false
	}
	switch v[0] {
	case '$':
		if expansions.MatchString(v) {
			return true
		}
	case '<', '{':
		if placeholders.MatchString(v) {
			return true
		}
	case 'o', 'e':
		if elsewhere.MatchString(v) {
			return true
		}
	}
	return onlyReference(v) || strings.IndexByte(v, '[') >= 0 && patternsValue.MatchString(v)
}

// bareReference is reference for the value s[a:b] of a text. Without quotes a
// blank ends it, so it can be the start of a reference, or code.
func bareReference(s string, a, b int) bool {
	v := s[a:b]
	if reference(v) {
		return true
	}
	if a > 0 && strings.IndexByte("\"'`\\", s[a-1]) >= 0 {
		return false
	}
	return (v[0] == '$' || v[0] == '<') && opened.MatchString(v) || strings.ContainsAny(v, "([{") && calls.MatchString(v)
}

// ------------------------------------------------------------------ names

// humps is a word as a name writes it: `api`, `API`, `accessToken`, `OAuth`.
const humps = `[A-Z]*[a-z]*(?:[A-Z][a-z]+){0,3}`

// requestIDs are the names AWS gives to the identifier of a request or of a
// version. `client_token` is another thing: the token of Vault and OpenBao.
var requestIDs = map[string]bool{"clientToken": true, "ClientToken": true, "lockToken": true, "LockToken": true}

// Whole names, in snake case. One more word names a credential
// (`FACEBOOK_PAGE_TOKEN`, `CSRF_SECRET_TOKEN`, `email_change_token`).
var (
	cursorName  = regexp.MustCompile(`^(?:(?:next|prev|previous|page|pagination|continuation|cursor|starting|start|sync|resume|resumption|delta|change|scroll|after|before)_)+token$`)
	csrfName    = regexp.MustCompile(`^(?:x_)?[cx]srf_?(?:middleware_?)?token$|^(?:authenticity|request_?verification)_?token$`)
	requestName = regexp.MustCompile(`^(?:client_request|idempotency)_token$`)
	// A setting that describes a credential: the name of one, the header or the
	// variable that carries it, the address that delivers it.
	describingName = regexp.MustCompile(`_(?:name|namespace|header)$`)
	variableName   = regexp.MustCompile(`_env(?:_var)?$`)
	addressName    = regexp.MustCompile(`_(?:endpoint|url|uri)$`)
	// A Kubernetes object that holds a credential, and a systemd line that loads one.
	objectName = regexp.MustCompile(`^(?:existing|image_pull|pull|github_config|(?:[a-z]+_)*(?:tls|cert))_secrets?$`)
	loadName   = regexp.MustCompile(`^(?:load_credential(?:_encrypted)?|import_credential)$`)

	plainWord    = regexp.MustCompile(`^` + humps + `(?:[_-]` + humps + `)*[,;]?$`)
	plainSetting = regexp.MustCompile(`^[A-Z]+[0-9]{0,2}(?:_(?:[A-Z]+[0-9]{0,2}|[0-9]{1,3}))*[,;]?$`)
	plainLabel   = regexp.MustCompile(`^[a-z]+(?:[.-][a-z]+)+[,;]?$`)
	plainAddress = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/(?:[A-Za-z._~-]{0,32}|v[0-9]))*[,;]?$`)
	// `NAME:/run/x`, `NAME:%h/x`, `NAME:` before a path that the code adds.
	loadedPath   = regexp.MustCompile(`^[A-Za-z0-9_.-]+:(?:(?:%[A-Za-z])?/[A-Za-z0-9_./%-]*)?$`)
	importedName = regexp.MustCompile(`^[A-Za-z0-9_.*?-]+(?::[A-Za-z0-9_.-]+)?$`) // ImportCredential takes a name, never a value
)

// handle reports a value whose name says that it is no credential: a cursor, a
// CSRF token, which is worth nothing without its session, the identifier of a
// request, or a setting that describes a credential. A setting (`PAGE_TOKEN`)
// is never a cursor.
func handle(name, v string) bool {
	if len(name) > maxName {
		return false
	}
	n := normalName(name)
	switch n[strings.LastIndexByte(n, '_')+1:] { // the last word says which names to try
	case "token", "csrftoken", "csrfmiddlewaretoken", "xsrftoken", "middlewaretoken", "requestverificationtoken":
		switch {
		case n == "token":
			return name == "_token" // the CSRF field of a Laravel form
		case csrfName.MatchString(n):
			return true
		case cursorName.MatchString(n), requestName.MatchString(n):
			return !upperName(name)
		case requestIDs[name]:
			return uuidValue.MatchString(v)
		}
	case "credentials":
		return n == "credentials" && v == "same-origin" // the mode of a fetch
	case "name", "namespace", "header":
		return describingName.MatchString(n) && plainWord.MatchString(v)
	case "env", "var":
		return variableName.MatchString(n) && plainSetting.MatchString(v)
	case "endpoint", "url", "uri":
		return addressName.MatchString(n) && plainAddress.MatchString(v)
	case "secret", "secrets":
		return objectName.MatchString(n) && plainLabel.MatchString(v)
	case "credential", "encrypted":
		return loadName.MatchString(n) && loadedPath.MatchString(v) || name == "ImportCredential" && importedName.MatchString(v)
	}
	return false
}

// documentHandle reports the UUID that names a document under the JSON key
// `secret`. Beside a key that owns secrets, or under one, it is a secret.
func documentHandle(name, v string) bool {
	return equalFoldLower(name, "secret") && uuidValue.MatchString(v)
}

// ownerName is the key of what has a secret of its own: a client, a webhook, a
// signature, an account.
var ownerName = regexp.MustCompile(`(?:^|_)(?:client|web_?hook|hook|jw[kst]|alg|algorithm|oauth2?|oidc|saml|hmac|sign|signing|signature|issuer|consumer|login|user_?name|app|application|credential|password|redirect|scope|grant|api|key)s?(?:_|$)`)

func owner(key string) bool {
	return len(key) <= maxName && !equalFoldLower(key, "secret") && ownerName.MatchString(normalName(key))
}

// ownerNear looks for the key of an owner in the text around a value: in the
// same object, above it, or in the object beside it.
func ownerNear(s string, a, b int) bool {
	const reach = 256
	return keyIn(s[max(0, a-reach):min(len(s), b+reach)], owner)
}

// hasOwner looks for it among the keys of the same object and those above it.
func hasOwner(object map[string]any, above []string) bool {
	for _, k := range above {
		if owner(k) {
			return true
		}
	}
	for k := range object {
		if owner(k) {
			return true
		}
	}
	return false
}

// keyIn reports a JSON key of the text s that passes the test.
func keyIn(s string, test func(string) bool) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != ':' || i == 0 || nameByte(s[i-1]) {
			continue
		}
		if name, sep := nameBefore(s, i); strings.Contains(sep, `"`) && test(name) {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------ messages

var (
	verdictWord = map[string]bool{"must": true, "does": true, "cannot": true, "can't": true, "should": true, "required": true, "invalid": true, "missing": true, "expired": true, "incorrect": true, "not": true, "too": true}
	subjectWord = map[string]bool{"password": true, "passwords": true, "field": true, "token": true, "value": true, "key": true, "secret": true, "credentials": true, "character": true, "characters": true, "string": true, "email": true, "match": true}
	messageKey  = map[string]bool{"message": true, "msg": true, "error": true, "reason": true, "detail": true}
	codeKey     = map[string]bool{"code": true, "rule": true} // beside a message only
)

// complaint reports the sentence that says what is wrong with a field: `The
// password confirmation does not match.` It names the field and gives a
// verdict: random words are a passphrase, and `the password is …` tells it.
func complaint(v string) bool {
	if len(v) > 200 {
		return false
	}
	verdict, subject, before := false, false, ""
	for _, w := range strings.FieldsFunc(v, isPySpace) {
		w = asciiLower(strings.Trim(w, ".,:;!()\"'"))
		letters, digits, _, symbols := countClass(w)
		if digits > 3 || digits > 0 && letters > 0 || symbols > 1 {
			return false
		}
		if (before == "is" || before == "are") && !verdictWord[w] {
			return false
		}
		before = w
		verdict = verdict || verdictWord[w]
		subject = subject || subjectWord[w]
	}
	return verdict && subject
}

// diagnostic reports the text of an error under the name of a field:
// `{"password": {"message": "too short", "code": "too_small"}}`. A code is the
// one of an error when a message stands beside it.
func diagnostic(key, v string, message func() bool) bool {
	if complaint(v) {
		return true
	}
	k := asciiLower(key)
	return (messageKey[k] || codeKey[k]) && !hasDigit(v) && wordy(v) && (!codeKey[k] || message())
}

func isMessage(key string) bool { return messageKey[asciiLower(key)] && !equalFoldLower(key, "error") }

func messageBeside(object map[string]any) bool {
	for k := range object {
		if isMessage(k) {
			return true
		}
	}
	return false
}

// messageNear looks for the message in the braces around the value s[a:b].
func messageNear(s string, a, b int) bool {
	const reach = 512
	before, after := s[max(0, a-reach):a], s[b:min(len(s), b+reach)]
	before = before[strings.LastIndexByte(before, '{')+1:]
	if i := strings.IndexByte(after, '}'); i >= 0 {
		after = after[:i]
	}
	return keyIn(before, isMessage) || keyIn(after, isMessage)
}

// ------------------------------------------------------------------ settings

const (
	maxSetting = 200             // bytes: nobody writes a longer name or path
	closing    = "[`.,;)\\]}]*$" // the punctuation of the text around a value
	// stateWord says how a credential is, in a table of them.
	stateWord = `(?:absent|allowed|available|configured|created|defined|delivered|denied|deployed|disabled|enabled|encrypted|enrolled|expired|forbidden|inherited|injected|installed|invalid|mapped|masked|missing|optional|pending|present|provided|redacted|refreshed|removed|required|revoked|rotated|sealed|unavailable|unchanged|unconfigured|undefined|unknown|unmapped|unset|updated|valid|validated)`
	// pathPart is a folder or a file as people name them: words with a short
	// number at most, a variable, no run of letters and digits.
	pathWord = `(?:[a-z]+[0-9]{0,2}|[0-9]{1,4})`
	pathPart = `(?:[._-]*` + pathWord + `(?:[._-]+` + pathWord + `)*|[A-Z]+(?:_[A-Z]+)*(?:\.[a-z]+)*|<[a-z_-]+>|%[A-Za-z]|\$(?:[A-Za-z_]+|\{[A-Za-z_]+\}))`
	itemWord = `[A-Za-z]{1,16}[0-9]{0,2}`
	item     = `(?:` + itemWord + `(?:[ _./-]` + itemWord + `){0,7}|<[A-Za-z][A-Za-z _-]{0,31}>|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})`
	// testPart is a word, a number, or a mix of two or three characters: a longer
	// mix can be a secret behind the word.
	testPart = `(?:[A-Za-z]+|[0-9]{1,10}|[A-Za-z][0-9][A-Za-z0-9]?|[A-Za-z]{2}[0-9]|[0-9][A-Za-z][A-Za-z0-9]?|[0-9]{2}[A-Za-z])`
)

var (
	// credentialKinds is the name of a kind of credential that a machine makes:
	// `access_key`, `stored-access-token`. People type `my-secret-key` and
	// `staging-password` as real ones.
	credentialKinds = regexp.MustCompile(`^(?:(?:[a-z]{1,16}[_ -]){0,6}(?:access|api|auth|bearer|csrf|deploy|id|refresh|session)[_ -](?:key|token)|(?:access|api|auth|bearer|client|deploy|encryption|id|private|public|refresh|secret|session|shared|signing|webhook)[_ -](?:id|key|secret|token))` + closing)
	// credentialVariable is the variable that holds one: `REDIS_PASSWORD`,
	// `CREDENTIAL_MARKER`. credentialWord tells it from another setting.
	credentialVariable = regexp.MustCompile(`^[A-Z]{1,16}[0-9]{0,2}(?:_(?:[A-Z]{1,16}[0-9]{0,2}|[0-9]{1,3}))+` + closing)
	credentialWord     = regexp.MustCompile(`(?:^|_)(?:CREDENTIALS?|KEY|PASS|PASSWD|PASSWORD|SECRET|TOKEN)(?:[^A-Z0-9]|$)`)
	// vaultField is a place in a vault, its last part the name of the field:
	// `GitHub bot:token`, `<item id>:password`. Plain names between the `:` are
	// no place: `service_account:secret` is a user and its password.
	vaultField = regexp.MustCompile(`^(?:` + item + `:){1,3}(?:key|notes|password|secret|token|username|(?:access|api|client|private|secret)_(?:id|key|secret|token))` + closing)
	plainNames = regexp.MustCompile(`^(?:` + itemWord + `(?:[_.-]` + itemWord + `){0,7}:){1,3}[a-z_]+` + closing)
	// A path from a folder that a Linux host has, or to a file with an extension.
	absolutePath = regexp.MustCompile(`^(?:file://)?(?:~|%[A-Za-z]|/(?:app|credentials|data|dev|etc|home|mnt|opt|proc|root|run|secrets|srv|tmp|usr|var|vault))(?:/` + pathPart + `)+/?` + closing)
	relativePath = regexp.MustCompile(`^(?:\.{1,2}/)*` + pathPart + `(?:/` + pathPart + `)*/` + pathPart + `\.(?:age|conf|cred|crt|enc|env|ini|js|json|key|md|pem|py|sh|sops|toml|ts|txt|ya?ml)` + closing)
	sealedValue  = regexp.MustCompile(`^ENC\[[A-Z0-9_]+,data:`) // SOPS: encrypted in its file
	// commandValue is a command that prints the value. typedValueIn is one whose
	// arguments can hold it.
	commandValue = regexp.MustCompile(`^\$\([a-z][a-z_./-]*[0-9]{0,3}[a-z_./-]*(?:[ \t]+[A-Za-z_./=:${}-]+)*[ \t]*$`)
	typedValueIn = regexp.MustCompile(`^\$\((?:echo|printf)(?:[ \t]|$)|[ \t]-[A-Za-z]|[ \t]--[a-z-]*(?:key|pass|pw|secret|token)`)
	// joinedValue is the code after the string that ends with the name:
	// `"…?token=" + token, `. `+horse` in quotes can be a password.
	joinedValue = regexp.MustCompile(`^[ \t]*[+,](?:[ \t]+[A-Za-z_$][A-Za-z_.$]*(?:\(\))?|[A-Za-z_$][A-Za-z_.$]*(?:\(\))?[ \t]*[,;+)\]])[ \t]*[,;+)\]]*[ \t]*$`)
	tagValue    = regexp.MustCompile(`^!(?:env_var|reference|secret|vault)$`) // a YAML tag: the value is elsewhere
	// stateValue is a cell of a table of credentials:
	// `API_KEY: refreshed=2027-01-02`. A lone word is none: `encrypted` and
	// `would-orchid` can be the credential.
	stateValue = regexp.MustCompile(`^` + stateWord + `=(?:true|false|yes|no|none|never|null|[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9:.]+(?:Z|[+-][0-9:]+)?)?)` + closing)
	testValue  = regexp.MustCompile(`^(?i:(?:` + testPart + `[ _.-])*(?:dummy|fake|fixture|invented|mock|placeholder|stub|synthetic|throwaway)(?:[ _.-]` + testPart + `)*)` + closing)
)

// setting reports the value s[a:b] of an assignment that stands beside the name
// of a credential and is none: what a configuration, a program, a test or a
// table of credentials holds there. In `name:value` the name is a user and the
// value its password.
func setting(s string, a, b int) bool {
	v := s[a:b]
	_, sep := nameBefore(s, a)
	if sep == ":" {
		return false
	}
	if sealedValue.MatchString(v) {
		return true
	}
	if len(v) > maxSetting {
		return false
	}
	if a > 0 && strings.IndexByte("\"'`\\", s[a-1]) >= 0 {
		if joinedValue.MatchString(v) {
			return true
		}
	} else if tagValue.MatchString(v) || strings.HasPrefix(sep, ":") && stateValue.MatchString(v) {
		return true
	}
	return commandValue.MatchString(v) && !typedValueIn.MatchString(v) ||
		absolutePath.MatchString(v) || relativePath.MatchString(v) ||
		vaultField.MatchString(v) && !plainNames.MatchString(v) ||
		credentialVariable.MatchString(v) && credentialWord.MatchString(v) ||
		credentialKinds.MatchString(v) || testValue.MatchString(v)
}

// ------------------------------------------------------------------ spans

// handleAt is handle for the value s[a:b] and the name before it. In
// `name:value` the name is a user and the value its password.
func handleAt(s string, a, b int) bool {
	name, sep := nameBefore(s, a)
	return sep != ":" && handle(name, s[a:b])
}

// guarded reports a span that stays readable.
func guarded(s string, sp span) bool {
	v := s[sp.a:sp.b]
	switch sp.rule {
	case "header-credential": // the scheme word may stand before the span, and a quote between: `'Authorization: Bearer '$TOKEN`
		before := strings.TrimRight(s[max(0, sp.a-maxSeparator):sp.a], " \t`\"'")
		word := len(before)
		for word > 0 && isASCIILetter(before[word-1]) {
			word--
		}
		if core := strings.Trim(v, "`.,;) \t"); reference(core) || onlyReference(before[word:]+" "+core) {
			return true
		}
		name, _ := nameBefore(s, sp.a)
		return csrfName.MatchString(normalName(name))
	case "json-secret-object":
		name, _ := nameBefore(s, sp.a)
		return reference(v) || handle(name, v) || diagnostic(name, v, func() bool { return messageNear(s, sp.a, sp.b) })
	case "json-secret-field":
		name, _ := nameBefore(s, sp.a)
		return reference(v) || handle(name, v) || complaint(v) || documentHandle(name, v) && !ownerNear(s, sp.a, sp.b)
	case "env-secret-assignment":
		return bareReference(s, sp.a, sp.b) || handleAt(s, sp.a, sp.b) || setting(s, sp.a, sp.b)
	case "cli-flag-secret":
		return bareReference(s, sp.a, sp.b) || handleAt(s, sp.a, sp.b)
	case "named-secret": // namedValue asked the rest; beside an owner, json-secret-field was here first
		name, sep := nameBefore(s, sp.a)
		end := sp.a - len(sep)
		return strings.Contains(sep, `"`) && strings.Contains(sep, ":") && phraseStart(s, end-len(name), end) == end-len(name) && documentHandle(name, v)
	}
	return false
}

// guardedLeaf is guarded for a string under a key of a structured value; above
// are the keys that lead to its object.
func guardedLeaf(object map[string]any, above []string, key, v string) bool {
	return reference(v) || handle(key, v) || complaint(v) || documentHandle(key, v) && !hasOwner(object, above)
}

const maxSeparator = 24 // the quotes, blanks and signs between a name and its value

// nameBefore is the identifier before the value at a, and what separates them.
func nameBefore(s string, a int) (name, sep string) {
	e := a
	for e > 0 && a-e < maxSeparator && !nameByte(s[e-1]) {
		e--
	}
	st := e
	for st > 0 && e-st < maxName && (nameByte(s[st-1]) || s[st-1] >= utf8.RuneSelf) { // `clé_token` is not `_token`
		st--
	}
	return strings.TrimLeft(s[st:e], "-"), s[e:a]
}

// keepSecrets drops the guarded spans.
func keepSecrets(d *document, spans []span) []span {
	if len(spans) == 0 {
		return spans
	}
	kept, links := spans[:0], d.shortLinks()
	for _, sp := range spans {
		if !links.holds(sp.a, sp.b) && !guarded(d.s, sp) {
			kept = append(kept, sp)
		}
	}
	return kept
}
