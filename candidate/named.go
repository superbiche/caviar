// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

// Profile full-2, part 2: a value that its name says is a credential.
//
// The redact-v8 rows know nine name families, after `=` or `:` or as a JSON
// key. This row knows more names (`DB_PASS`, `passphrase`, `*_KEY`, `*_SALT`,
// `mot de passe`…) in more places: PHP and Ruby arrays, Python dicts, calls
// such as `define('X', 'v')`, name/value pairs, XML elements, command flags,
// tables. It runs after every other row, so it only sees what they left.
//
// Precision comes from the value, not from the place. A name that can only
// hold a credential (`password`) needs a value that is not a word, a
// reference, a path or code. A name that often holds something else (`*_KEY`)
// needs a long opaque token. No entropy is measured.

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	maxName    = 96   // a longer identifier run is not a name
	maxValue   = 1024 // a longer quoted value is a document, not a password
	maxBare    = 256  // the same for a bare one (P4: names nested in one value each read it)
	minWeakLen = 16   // the shortest value a weak name's test accepts
	pairReach  = 128  // between a name and its `value:` in a name/value pair
)

type nameKind uint8

const (
	nameNone   nameKind = iota
	nameWeak            // may hold a credential: `ENCRYPTION_KEY`, `cache_key`
	nameStrong          // holds a credential: `DB_PASS`
	nameWords           // holds a list of words: `mnemonic`
)

var scanNames = newCandidateScan(candidateSpec{body: `(?i)[a-z]`, ci: true, needles: []string{
	"pass", "pwd", "secret", "token", "key", "credential", "mdp", "salt", "pepper", "psk", "_dsn", "_auth", "jwt", "bearer", "mnemonic", "seed_phrase", "seedphrase", "rootpw", "bindpw", "_pw", "_pat", "contrasena", "passwort", "kennwort"}})

// strongNames are the endings of a name that holds a credential: a whole word
// at the end of the name.
var strongNames = []string{"password", "passwd", "passphrase", "passcode", "passwort", "kennwort", "contrasena", "pass", "pwd", "mdp", "mot_de_passe", "motdepasse",
	"secret", "token", "apikey", "api_key", "access_key", "accesskey", "secret_key", "secretkey", "private_key", "privatekey", "master_key", "masterkey",
	"preshared_key", "psk", "credential", "credentials", "jwt", "bearer", "rootpw", "bindpw", "pw", "encryption_key", "signing_key", "account_key", "shared_access_key", "auth_key", "authkey", "license_key"}

// gluedNames also count at the end of a longer word (`smtppassword`).
var gluedNames = []string{"password", "passwd", "passphrase", "apikey", "secretkey", "privatekey", "accesskey", "authtoken", "clientsecret", "accesstoken"}

// passHolders are the words `pass` and `pwd` are glued to (`dbpass`, never `bypass`).
var passHolders = []string{"db", "user", "root", "admin", "smtp", "mail", "imap", "ftp", "sql", "pg", "redis", "store", "key", "require", "my", "http", "proxy", "ldap", "bind", "app", "login", "auth", "ssh", "rcon", "web", "database", "master", "old", "new"}

// notTokens are words before `token` that make it a piece of text (a cursor and a
// CSRF token: handle, guards.go).
var notTokens = []string{"pad", "eos", "bos", "unk", "sep", "mask", "cls", "stop", "start", "end", "special", "max", "min", "num", "total", "per", "last", "first", "cancel", "cancellation", "first_token", "current", "image", "audio", "text", "prompt", "completion", "input", "output"}

// notPasses are words before `pass` that make it one run over some work.
var notPasses = []string{"render", "shader", "shadow", "geometry", "lighting", "light", "compute", "depth", "color", "blur", "bloom", "post", "forward", "deferred", "compiler", "optimization", "opt", "first", "second", "third", "final", "multi", "single", "two", "one", "boarding", "bus", "ski", "season"}

// notSecretKeys are words before `key` that make it an identifier.
var notSecretKeys = []string{"public", "pub", "primary", "foreign", "partition", "sort", "cache", "object", "s3", "hash", "range", "map", "json", "group", "row", "index", "unique", "i18n", "translation", "trans", "lang", "label", "routing", "message", "event", "composite", "idempotency", "dedupe", "deduplication", "dedup", "lookup", "registry", "host", "known", "hot", "short", "shortcut", "react", "query", "lock", "queue", "column", "col", "field", "table", "db", "entity", "parent", "child", "node", "metric", "tag", "config", "setting", "settings", "option", "param", "header", "attr", "attribute", "property", "prop", "item", "record", "document", "doc", "file", "path", "storage", "bucket", "redis", "memcache", "memo", "session", "state", "store", "sorting", "order", "filter", "search_results", "surrogate", "natural", "business", "job", "task", "issue", "project", "jira", "ticket", "space", "license_plate", "arrow", "enter", "escape", "any", "press", "which", "error", "log", "trace", "span", "context", "locale", "resource", "dictionary", "dict", "enum", "test_case", "commit", "build", "artifact", "image", "layer", "asset", "content", "version", "release", "component", "ssh", "host_key", "restore", "finding", "claim", "topic", "subscription_topic", "feature", "flag", "experiment", "thread", "conversation", "request", "client_request", "dns", "zone", "site", "recaptcha_site", "publishable", "pk", "websocket", "socket", "kms", "gpg", "pgp", "signing_public", "id", "answer"}

var nameQualifiers = []string{"value", "val", "string", "str", "b64", "base64", "hex", "raw", "plain", "plaintext", "prod", "production", "dev", "staging", "stage", "test", "live", "old", "new", "prev", "previous", "next", "current", "confirm", "confirmation", "default", "enc", "encrypted", "main", "backup", "v1", "v2", "v3"}

func endsWithWord(name, word string) bool {
	return strings.HasSuffix(name, word) && (len(name) == len(word) || name[len(name)-len(word)-1] == '_')
}

func hasEnding(name string, words []string) bool {
	for _, w := range words {
		if endsWithWord(name, w) {
			return true
		}
	}
	return false
}

// normalName writes a name in snake case: `dbPass`, `DB-PASS` and `db.pass`
// are `db_pass`.
func normalName(name string) string {
	var buf [2 * maxName]byte
	n := 0
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '-' || c == '.' || c == '_' || c == ' ':
			if n > 0 && buf[n-1] != '_' {
				buf[n] = '_'
				n++
			}
			continue
		case c >= 'A' && c <= 'Z':
			lower := func(j int) bool { return j < len(name) && name[j] >= 'a' && name[j] <= 'z' }
			if i > 0 && n > 0 && buf[n-1] != '_' && (lower(i-1) || name[i-1] >= '0' && name[i-1] <= '9' && lower(i+1) || lower(i+1) && name[i-1] >= 'A' && name[i-1] <= 'Z') {
				buf[n] = '_'
				n++
			}
			c += 'a' - 'A'
		}
		buf[n] = c
		n++
	}
	for n > 0 && buf[n-1] == '_' {
		n--
	}
	return string(buf[:n])
}

func classifyName(raw string) nameKind {
	name := normalName(raw)
	for { // `DB_PASS_1`, `password_confirmation`, `API_KEY_PROD`
		cut := strings.LastIndexByte(name, '_')
		last := name[cut+1:]
		if cut > 0 && (last != "" && strings.Trim(last, "0123456789") == "" || hasEnding(last, nameQualifiers)) {
			name = name[:cut]
			continue
		}
		break
	}
	if n := strings.TrimRight(name, "0123456789"); n != "" && n[len(n)-1] != '_' {
		name = n
	}
	if endsWithWord(name, "token") && len(name) > 6 && hasEnding(name[:len(name)-6], notTokens) {
		return nameNone
	}
	if endsWithWord(name, "pass") && len(name) > 5 && hasEnding(name[:len(name)-5], notPasses) {
		return nameNone
	}
	if hasEnding(name, strongNames) {
		return nameStrong
	}
	for _, w := range gluedNames {
		if strings.HasSuffix(name, w) {
			return nameStrong
		}
	}
	last := name[strings.LastIndexByte(name, '_')+1:]
	for _, w := range []string{"pass", "pwd"} {
		if holder, ok := strings.CutSuffix(last, w); ok {
			for _, h := range passHolders {
				if holder == h {
					return nameStrong
				}
			}
		}
	}
	switch last {
	case "salt", "pepper", "dsn", "auth", "pat": // `regex_pat` is a pattern
		return nameWeak
	case "mnemonic", "seedphrase":
		return nameWords
	case "phrase":
		if endsWithWord(name, "seed_phrase") {
			return nameWords
		}
	case "key":
		if len(name) > 4 && !hasEnding(name[:len(name)-4], notSecretKeys) {
			return nameWeak
		}
	}
	return nameNone
}

// ------------------------------------------------------------------ the value

var (
	templatedValue = regexp.MustCompile(`\$\{|\$\(|\{\{|<%|%\(|#\{|^\$[A-Za-z_]|\$[A-Z_]{3,}|^[%@&][A-Za-z_.-]+%?$|^\*[A-Za-z0-9_.-]+\*?$|\*\*|^%[-0-9.]*[a-z]$`)
	codeValue      = regexp.MustCompile(`^process\.env\.|\|\||&&|\?\?|\(\)|=>|->|::|\)\.|</|^[A-Za-z_$][A-Za-z0-9_$.]*[(\[]|[)\]];?$`)
	pathValue      = regexp.MustCompile(`^(?:[A-Za-z]:[\\/]|~?/|\.{1,2}/)|://|^[a-z0-9_.@-]+(?:/[a-z0-9_.@-]+)+$`)
	fileValue      = regexp.MustCompile(`(?i)\.(?:pem|key|crt|cer|json|ya?ml|txt|p12|pfx|jks|php|jsx?|tsx?|py|go|rb|java|env|conf|cfg|ini|toml|md|html?|sh|gpg|age|enc|log|local|internal|com|org|net|io|fr)$`)
	emailValue     = regexp.MustCompile(`^[A-Za-z0-9._%+-]+(?:@|%40)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?:%2F|$)`)
	uuidValue      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	dateValue      = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}|^[0-9]{1,2}[:/][0-9]{2}[:/]`)
	tokenValue     = regexp.MustCompile(`^[A-Za-z0-9+/=_.:~-]+$`)
	validatorValue = regexp.MustCompile(`^[a-z_]+(?::[A-Za-z0-9_,.]+)?(?:\|[a-z_]+(?::[A-Za-z0-9_,.]+)?)+$`)
)

// templated reports a value that names a secret instead of being one, or that is
// masked already (`ab****yz`).
func templated(v string) bool { return templatedValue.MatchString(v) }

// wordy reports a slug: words, short numbers and versions, joined by
// punctuation (`user-profile-v2`, `aes-256-gcm`).
func wordy(v string) bool {
	for len(v) > 0 {
		i := strings.IndexAny(v, "-_.:/ ,")
		piece := v
		if i < 0 {
			v = ""
		} else {
			piece, v = v[:i], v[i+1:]
		}
		j := 0
		for j < len(piece) && isASCIILetter(piece[j]) {
			j++
		}
		k := j
		for k < len(piece) && piece[k] >= '0' && piece[k] <= '9' {
			k++
		}
		if k < len(piece) || j > 0 && k-j > 2 && j > 1 || k-j > 8 || j > 20 || mixedCase(piece[:j]) {
			return false
		}
	}
	return true
}

// mixedCase reports letters that no identifier style writes: more than three
// changes from lower to upper case.
func mixedCase(s string) bool {
	n := 0
	for i := 1; i < len(s); i++ {
		if s[i-1] >= 'a' && s[i-1] <= 'z' && s[i] >= 'A' && s[i] <= 'Z' {
			n++
		}
	}
	return n > 3
}

func countClass(s string) (letters, digits, uppers, symbols int) {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'A' && c <= 'Z':
			uppers++
			letters++
		case c >= 'a' && c <= 'z':
			letters++
		default:
			symbols++
		}
	}
	return
}

// opaqueToken is the test of a weak name's value, and of a bare URL user: a
// long token of letters and digits that is not a slug, a path or an id.
func opaqueToken(v string) bool {
	v = strings.TrimPrefix(v, "base64:")
	if len(v) < minWeakLen || !tokenValue.MatchString(v) || strings.ContainsAny(v, ":") || pathValue.MatchString(v) || fileValue.MatchString(v) || uuidValue.MatchString(v) || dateValue.MatchString(v) || wordy(v) {
		return false
	}
	letters, digits, _, _ := countClass(v)
	return letters >= 2 && digits >= 2 || mixedCase(v)
}

// password is the test of a strong name's value. loose is a configuration
// line (`DB_PASS=…`), where a plain word is the password itself; quotes admit
// the punctuation that ends a bare value in code.
func password(v string, loose, quoted bool) bool {
	letters, digits, uppers, symbols := countClass(v)
	if letters+digits < 4 {
		return false
	}
	if !loose {
		signal := digits > 0 && letters > 0 || strings.ContainsAny(v, "!@#%^&*+=~$?") && symbols < letters+digits || uppers > 0 && mixedCase(v)
		if !signal || led(v) || strings.Contains(v, "...") {
			return false
		}
		if strings.ContainsAny(v, "(){}[]|<>,;") && !(quoted && uppers > 0 && letters > uppers && digits > 0) {
			return false // code, a list, a type
		}
	}
	if strings.IndexFunc(v, isPySpace) >= 0 || codeValue.MatchString(v) || pathValue.MatchString(v) || emailValue.MatchString(v) || validatorValue.MatchString(v) || assignNumeric.MatchString(v) || dateValue.MatchString(v) || fileValue.MatchString(v) {
		return false
	}
	if loose {
		return !assignDotted.MatchString(v)
	}
	return !wordy(v)
}

// mixed reports a value that no name in a sentence looks like (`sha256sum`,
// `OAuth2Client`, `Invalid!`): digits in two places, a digit and a symbol, or
// letters in a mix of cases.
func mixed(v string) bool {
	return digitRuns(v) > 1 || hasDigit(v) && strings.ContainsAny(strings.TrimRight(v, "!?"), "!@#$%^&*+=~?") || mixedCase(v)
}

func digitRuns(v string) int {
	n := 0
	for i := 0; i < len(v); i++ {
		if v[i] >= '0' && v[i] <= '9' && (i == 0 || v[i-1] < '0' || v[i-1] > '9') {
			n++
		}
	}
	return n
}

// led reports a value that is itself a `name=value`: the inner name decides.
func led(v string) bool {
	i, joined := 0, false
	for i < len(v) && (isASCIILetter(v[i]) || v[i] == '_' || v[i] == '-' || joined && v[i] >= '0' && v[i] <= '9') {
		joined = joined || v[i] == '_' || v[i] == '-'
		i++
	}
	return i > 1 && i+1 < len(v) && (v[i] == '=' && v[i+1] != '=' || v[i] == ':')
}

// testResult reports `PASS: TestName` and `pass: case-12`: the bare word is
// also what a test runner prints.
func testResult(name, v string, quoted bool) bool {
	if quoted || !equalFoldLower(name, "pass") || len(name) != 4 {
		return false
	}
	letters, digits, uppers, _ := countClass(v)
	return name == "PASS" || digits == 0 || uppers == 0 || uppers == letters || strings.ContainsAny(v, "_-/:") || strings.HasPrefix(v, "Test")
}

func wordList(v string) bool {
	words := strings.Fields(v)
	if len(words) < 12 || len(words) > 24 {
		return false
	}
	for _, w := range words {
		if len(w) < 3 || len(w) > 8 || strings.Trim(w, "abcdefghijklmnopqrstuvwxyz") != "" {
			return false
		}
	}
	return true
}

// ------------------------------------------------------------------ the place

var (
	pairValue   = regexp.MustCompile(`(?i)^(?:,\s*\\*"[a-z_]+\\*"\s*:\s*(?:true|false|null|\\*"[a-z_]{0,16}\\*")){0,2}\s*,?\s*(?:-\s*)?(?:\\*["'])?(?:value|defaultvalue|default_value|content|val)(?:\\*["'])?\s*[:=]\s*`)
	typedValue  = regexp.MustCompile(`^(?:[ \t]*[?!]?:[ \t]*|[ \t]+)[A-Za-z_][A-Za-z0-9_.<>\[\]| ]{0,40}[ \t]=[ \t]*`)
	fallback    = regexp.MustCompile(`^[ \t]*\]?\)?[ \t]*(?:\|\||\?\?|\?:|or)[ \t]*`)
	assignSep   = regexp.MustCompile(`^[ \t]*\]?[ \t]*(?:=>|:=|=|:)[ \t]*`)
	tableSep    = regexp.MustCompile(`^[ \t]*(?:\||│|┃|\t)[ \t]*`)
	proseSep    = regexp.MustCompile(`^["'` + "`" + `*]{0,3}[ \t]+(?:is|est|was|are)[ \t]*:?[ \t]*`)
	blockScalar = regexp.MustCompile(`^[|>][-+]?[ \t]*\r?\n[ \t]+`)
	tagPair     = regexp.MustCompile(`^</(?:name|key)>\s*<(?:value|string)>`)
	blankCaller = regexp.MustCompile(`(?:^|[\s;])(?:ENV|SetEnv|config|fastcgi_param|uwsgi_param|set|SET|\\set|config set|CONFIG SET|requirepass|masterauth)[ \t]+$`)
)

type place struct {
	vs     int  // where the value starts, its quote included
	prose  bool // the value is a word of a sentence
	quoted bool // only a quoted value counts there
	table  bool // the value is a table cell
	loose  bool // a configuration line
	markup bool // the value ends at the next tag
}

// valuePlace finds where the value of the name s[rs:re] starts.
func valuePlace(s string, rs, re int) (place, bool) {
	i := re
	quote, depth := byte(0), 0
	if rs > 0 && strings.IndexByte("\"'`", s[rs-1]) >= 0 {
		for j := rs - 2; j >= 0 && s[j] == '\\' && depth < MaxEscapeBackslashes; j-- {
			depth++
		}
		if j := i + depth; j < len(s) && s[j] == s[rs-1] && strings.Count(s[i:j], `\`) == depth {
			quote, i = s[rs-1], j+1
		}
	}
	rest := s[i:min(len(s), i+pairReach)]
	if rest == "" {
		return place{}, false
	}
	before := rs
	if quote != 0 {
		before -= 1 + depth
	}
	prev := before
	for prev > 0 && (s[prev-1] == ' ' || s[prev-1] == '\t') {
		prev--
	}
	switch rest[0] {
	case '>': // <password>…</password>, <string name="password">…</string>
		if before > 0 && (s[before-1] == '<' || quote != 0 && s[before-1] == '=') {
			return place{vs: i + 1, markup: true}, true
		}
		return place{}, false
	case '<': // <name>password</name><value>…</value>
		if m := matchAt(tagPair, rest, 0); m != nil {
			return place{vs: i + m[1], markup: true}, true
		}
		return place{}, false
	case '(': // setPassword("…")
		if quote == 0 && !strings.Contains(s[rs:re], ".") || strings.LastIndexByte(s[rs:re], '.') >= 0 {
			if n := normalName(s[rs+strings.LastIndexByte(s[rs:re], '.')+1 : re]); !readsSecret(n) {
				return place{vs: blankEnd(s, i+1), quoted: true}, true
			}
		}
		return place{}, false
	case '\n', '\r', ',', ' ', '\t', '"', '\'', '\\':
		// a name/value pair: the name is itself the value of a `name` key
		if prev > 0 && (s[prev-1] == ':' || s[prev-1] == '=') {
			if m := matchAt(pairValue, s[:i+len(rest)], i); m != nil {
				return place{vs: m[1]}, true
			}
		}
	}
	if quote != 0 && rest[0] == ',' && prev > 0 && (s[prev-1] == '(' || s[prev-1] == ',') { // define('X', 'v')
		return place{vs: blankEnd(s, i+1), quoted: true}, true
	}
	if m := matchAt(typedValue, s[:i+len(rest)], i); m != nil {
		return place{vs: m[1], quoted: true}, true
	}
	if m := matchAt(fallback, s[:i+len(rest)], i); m != nil {
		return place{vs: m[1], quoted: true}, true
	}
	if m := matchAt(assignSep, s[:i+len(rest)], i); m != nil {
		if m[1] < len(s) && strings.IndexByte("=~:", s[m[1]]) >= 0 || m[1]-m[0] == 1 && s[m[0]] == ':' && quote == 0 && m[1] < len(s) && s[m[1]] == ':' {
			return place{}, false // a comparison, a `::` path
		}
		return place{vs: m[1], loose: quote == 0 && strings.IndexByte(s[m[0]:m[1]], '=') >= 0 && upperName(s[rs:re])}, true
	}
	if m := matchAt(tableSep, s[:i+len(rest)], i); m != nil && quote == 0 {
		return place{vs: m[1], table: true}, true
	}
	if m := matchAt(proseSep, rest, 0); m != nil {
		return place{vs: i + m[1], prose: true}, true
	}
	if rest[0] == ' ' || rest[0] == '\t' {
		vs := blankEnd(s, i)
		if vs < len(s) && (s[vs] == '"' || s[vs] == '\'') { // ALTER ROLE app PASSWORD '…'
			return place{vs: vs, quoted: true}, true
		}
		if s[rs] == '-' || quote == 0 && blankCaller.MatchString(s[max(0, rs-24):rs]) || strings.HasSuffix(s[rs:re], "requirepass") || strings.HasSuffix(s[rs:re], "masterauth") {
			return place{vs: vs, loose: s[rs] != '-' && upperName(s[rs:re])}, true
		}
	}
	return place{}, false
}

// readsSecret reports a call that takes the name of a secret, not its value.
func readsSecret(call string) bool {
	first, _, _ := strings.Cut(call, "_")
	switch first {
	case "get", "find", "fetch", "read", "load", "lookup", "resolve", "validate", "check", "verify", "compare", "generate", "create", "make", "new", "test", "is", "has", "need", "require", "parse", "decode", "delete", "remove", "revoke", "list", "show", "print", "log", "describe", "it", "on", "handle", "use", "refresh", "rotate":
		return true
	}
	return false
}

func upperName(name string) bool {
	upper := false
	for i := 0; i < len(name); i++ {
		if name[i] >= 'a' && name[i] <= 'z' {
			return false
		}
		upper = upper || name[i] >= 'A' && name[i] <= 'Z'
	}
	return upper
}

// valueAt reads the value at p: s[a:b], without its quotes.
func valueAt(s string, p place, param bool) (a, b int, quoted, ok bool) {
	i := p.vs
	limit := min(len(s), i+maxValue)
	if i >= limit {
		return
	}
	if p.markup {
		j := strings.IndexByte(s[i:limit], '<')
		if j < 0 {
			return
		}
		v := pyStrip(s[i : i+j])
		a = i + strings.Index(s[i:i+j], v)
		return a, a + len(v), true, v != ""
	}
	if i+1 < limit && strings.IndexByte("bBrRfFuU@$", s[i]) >= 0 && (s[i+1] == '"' || s[i+1] == '\'') { // b"…", @"…"
		i++
	}
	if m := matchAt(blockScalar, s[:limit], i); m != nil { // `password: |` and the value on the next line
		i = m[1]
	}
	depth := 0
	for i+depth < limit && s[i+depth] == '\\' {
		depth++
	}
	if j := i + depth; j < limit && strings.IndexByte("\"'`", s[j]) >= 0 {
		quote := s[j]
		a = j + 1
		for k := a; k < limit && s[k] != '\n'; k++ {
			if s[k] != quote {
				continue
			}
			run := 0
			for k-run-1 >= a && s[k-run-1] == '\\' {
				run++
			}
			if run == depth {
				return a, k - run, true, true
			}
			if run < depth {
				return
			}
		}
		return
	}
	if p.quoted || depth > 0 {
		return
	}
	limit = min(limit, i+maxBare)
	for b = i; b < limit; {
		c := s[b]
		if c < utf8.RuneSelf {
			if bareStops[c] || c == '<' || c == '`' || param && (c == '&' || c == '#') || (c == ';' || c == ',') && !p.loose || p.table && c == '|' {
				break
			}
			b++
			continue
		}
		r, w := utf8.DecodeRuneInString(s[b:])
		if isPySpace(r) || r == '│' || r == '┃' {
			break
		}
		b += w
	}
	if b == limit && limit < len(s) {
		return
	}
	for b > i && strings.IndexByte(",;)]}", s[b-1]) >= 0 {
		b--
	}
	return i, b, false, b > i
}

// namedApply redacts the values of credential names. Each identifier run is
// read once, and every look around it is bounded, so the pass is linear.
func (r *Redactor) namedApply(d *document, counts map[string]int) (string, error) {
	s, o := d.s, d.owned()
	var spans []span
	loc := scanNames.scanner(d)
	for pos := 0; pos < len(s); {
		f, which := loc.next(pos)
		if f < 0 {
			break
		}
		loc.skipCandidate(which)
		rs, re := f, f
		for rs > pos && f-rs < maxName && nameByte(s[rs-1]) {
			rs--
		}
		for re < len(s) && nameByte(s[re]) {
			re++
		}
		pos = re
		if re-rs > maxName || re >= len(s) {
			continue
		}
		if rs > 0 && s[rs-1] == '\\' && strings.IndexByte("nrtbf", s[rs]) >= 0 {
			rs++
		}
		kind := classifyName(s[rs:re])
		if re-rs == 5 && rs >= 7 && equalFoldLower(s[rs-7:re], "mot de passe") {
			kind = nameStrong
		}
		if kind == nameNone {
			kind = spacedKey(s, rs, re)
		}
		if kind == nameNone {
			continue
		}
		p, ok := valuePlace(s, rs, re)
		if !ok {
			continue
		}
		a, b, quoted, ok := valueAt(s, p, rs > 0 && (s[rs-1] == '?' || s[rs-1] == '&'))
		if !ok {
			continue
		}
		v := s[a:b]
		if p.prose && !quoted {
			v = strings.TrimRight(v, "!?.")
			b = a + len(v)
		}
		if r.namedValue(kind, s[rs:re], v, p.loose, quoted) && (!p.prose || kind == nameWords || mixed(v)) && !o.overlaps(a, b) {
			spans = append(spans, r.captureSpan(a, b, "named-secret", v))
			pos = max(pos, b)
		}
	}
	out, applied := r.applySpans(s, spans, o)
	merge(counts, applied)
	return out, nil
}

// namedValue is the test of the value v of a name of this kind.
func (r *Redactor) namedValue(kind nameKind, name, v string, loose, quoted bool) bool {
	if kind == nameNone || !r.eligible(v, Floor) || templated(v) || handle(name, v) {
		return false
	}
	switch kind {
	case nameStrong:
		return password(v, loose && !quoted, quoted) && !testResult(name, v, quoted)
	case nameWeak:
		return opaqueToken(v)
	default:
		return wordList(v)
	}
}

// pairNames are the keys that hold the name in a name/value object, and
// pairValues those that hold its value: `{"name": "DB_PASS", "value": "…"}`.
var (
	pairNames  = []string{"name", "key", "Name", "Key"}
	pairValues = map[string]bool{"value": true, "Value": true, "defaultValue": true, "default_value": true, "content": true}
)

// namedLeaf reports that a string leaf of a structured value holds a
// credential: its key says so, or the name beside it in a name/value object.
func (r *Redactor) namedLeaf(object map[string]any, key, v string) bool {
	if len(v) > maxValue {
		return false
	}
	if len(key) <= maxName && r.namedValue(classifyName(key), key, v, false, true) {
		return true
	}
	if pairValues[key] {
		for _, k := range pairNames {
			if name, ok := object[k].(string); ok && len(name) <= maxName && r.namedValue(classifyName(name), name, v, false, true) {
				return true
			}
		}
	}
	return false
}

// spacedKey reads a label of two words: `API key: …`, `Secret access key: …`.
func spacedKey(s string, rs, re int) nameKind {
	if re-rs != 3 || !equalFoldLower(s[rs:re], "key") || rs < 4 || s[rs-1] != ' ' {
		return nameNone
	}
	st := rs - 1
	for st > 0 && rs-st < 16 && isASCIILetter(s[st-1]) {
		st--
	}
	switch asciiLower(s[st : rs-1]) {
	case "api", "access", "secret", "private", "master", "auth", "encryption", "signing", "license", "account", "preshared", "deploy", "admin", "service":
		return nameStrong
	}
	return nameNone
}

func nameByte(c byte) bool { return cliGlue(c) || c == '.' }

// ------------------------------------------------------------------ command flags

// commandFlag is a command whose short flag takes a credential.
type commandFlag struct {
	command string
	flags   string // the letters of the flags
	user    byte   // the flag takes `user<sep>password`
	noun    bool   // the name is also a service or a protocol: it counts only where a command starts
}

var commandFlags = []commandFlag{
	{"curl", "uU", ':', false}, {"sshpass", "p", 0, false}, {"redis-cli", "a", 0, false},
	{"docker login", "p", 0, false}, {"podman login", "p", 0, false}, {"registry login", "p", 0, false}, {"nerdctl login", "p", 0, false}, {"az login", "p", 0, false},
	{"mongo", "p", 0, true}, {"mongosh", "p", 0, false}, {"mongodump", "p", 0, false}, {"mongorestore", "p", 0, false}, {"mongoexport", "p", 0, false}, {"mongoimport", "p", 0, false}, {"mongostat", "p", 0, false},
	{"sqlcmd", "P", 0, false}, {"cqlsh", "p", 0, false}, {"ldapsearch", "w", 0, false}, {"ldapmodify", "w", 0, false}, {"ldapadd", "w", 0, false}, {"ldapwhoami", "w", 0, false},
	{"mosquitto_pub", "P", 0, false}, {"mosquitto_sub", "P", 0, false}, {"smbclient", "U", '%', false}, {"rabbitmqadmin", "p", 0, false},
	{"ftp", "u", ',', true}, {"httpie", "a", ':', true}, {"http", "a", ':', true}, {"unzip", "P", 0, false},
}

var scanCommands = func() *candidateScan {
	needles := make([]string, len(commandFlags))
	for i, c := range commandFlags {
		needles[i] = c.command
	}
	return newCandidateScan(candidateSpec{body: `[a-z]`, needles: needles, wordStart: true})
}()

var portMapping = regexp.MustCompile(`^(?:.+:)?[0-9-]+:[0-9-]+(?:/[a-z]+)?$`) // `docker run --name mongo -p 27017:27017`

const maxCommand = 1024 // how far a flag is looked for after its command

// commandAt is the command that the text at f runs, if any.
func commandAt(s string, f int) (cmd commandFlag, ok bool) {
	for _, c := range commandFlags {
		if e := f + len(c.command); strings.HasPrefix(s[f:], c.command) && e < len(s) && (s[e] == ' ' || s[e] == '\t') {
			return c, !c.noun || commandStart(s, f)
		}
	}
	return cmd, false
}

// commandStart reports that a command can start at f: at the start of a line,
// after a prompt, a separator or a quote, or after a word that runs its
// argument.
func commandStart(s string, f int) bool {
	e := f
	for e > 0 && (s[e-1] == ' ' || s[e-1] == '\t') {
		e--
	}
	if e == 0 || strings.IndexByte("\n;|&($#>`\"'", s[e-1]) >= 0 {
		return true
	}
	st := e
	for st > 0 && e-st < 8 && nameByte(s[st-1]) {
		st--
	}
	switch s[st:e] {
	case "sudo", "time", "then", "do", "else", "nohup", "env", "--":
		return e < f
	}
	return false
}

// commandEnds reports that the command started at f ends at i.
func commandEnds(s string, f, i int) bool {
	switch s[i] {
	case '\n':
		return s[i-1] != '\\'
	case ';', '|', '`':
		return true
	case '&': // `&&` and ` &`, not the `&` of a URL
		return s[i-1] == ' ' || i+1 < len(s) && s[i+1] == '&'
	case '"', '\'': // the quote that opens just before the command
		return f > 0 && s[f-1] == s[i] && (s[i-1] == '\\') == (f > 1 && s[f-2] == '\\')
	}
	return false
}

func (r *Redactor) commandApply(d *document, counts map[string]int) (string, error) {
	s, o := d.s, d.owned()
	var spans []span
	loc := scanCommands.scanner(d)
	for pos := 0; pos < len(s); {
		f, which := loc.next(pos)
		if f < 0 {
			break
		}
		loc.skipCandidate(which)
		pos = f + 1
		cmd, ok := commandAt(s, f)
		if !ok {
			continue
		}
		end := min(len(s), f+maxCommand)
		for { // a command inside this one has its own flags: `docker exec mongo sh -c "curl …"`
			next, which := loc.next(pos)
			if next < 0 || next >= end {
				break
			}
			if _, ok := commandAt(s, next); ok {
				end = next
				break
			}
			loc.skipCandidate(which)
		}
		open := 0 // parentheses
		i := f + len(cmd.command)
		for i < end {
			c := s[i]
			if c == '(' {
				open++
			} else if c == ')' {
				open--
			}
			if open < 0 || commandEnds(s, f, i) { // `$(sudo redis-cli ping)`
				break
			}
			if (c == ' ' || c == '\t') && i+2 < end && s[i+1] == '-' {
				vs := -1
				if strings.IndexByte(cmd.flags, s[i+2]) >= 0 {
					vs = i + 3
				} else if cmd.user != 0 {
					for _, long := range []string{"--user", "--proxy-user", "--auth"} {
						if e := i + 1 + len(long); strings.HasPrefix(s[i+1:], long) && e < end && strings.IndexByte(" \t=", s[e]) >= 0 { // not `--user-agent`
							vs = e
						}
					}
				}
				if vs > 0 && vs < end {
					spaced := strings.IndexByte(" \t=", s[vs]) >= 0
					if spaced {
						vs = blankEnd(s, vs+1)
					}
					if a, b, quoted, ok := valueAt(s, place{vs: vs, loose: true}, false); ok {
						if cmd.user != 0 {
							j := strings.IndexByte(s[a:b], cmd.user)
							if j < 0 || !spaced && strings.IndexByte(s[a:a+j], '=') >= 0 { // `-user-agent=App:v2`
								i = b
								continue
							}
							a += j + 1
						}
						if v := s[a:b]; runeLen(v) >= 6 && (spaced && v[0] != '-' || quoted || cmd.user != 0 || password(v, false, false)) && !exempt(v) && !marked(v) && !templated(v) && !o.overlaps(a, b) && !assignNumeric.MatchString(v) && strings.Trim(v, "0123456789") != "" && !portMapping.MatchString(v) && !pathValue.MatchString(v) {
							spans = append(spans, r.captureSpan(a, b, "cli-flag-secret", v))
						}
						i, pos = b, max(pos, b)
						continue
					}
				}
			}
			i++
		}
		pos = max(pos, i)
	}
	out, applied := r.applySpans(s, spans, o)
	merge(counts, applied)
	return out, nil
}

// ------------------------------------------------------------------ profile full-2

// extendedRules are the rows full-2 adds after the whole redact-v8 table. They
// read what that table left, so full-2 redacts everything full-1 does, with
// the same markers.
func (r *Redactor) extendedRules() []rule {
	rows := make([]rule, 0, len(shapeRows)+3)
	rows = append(rows, rule{id: "pem-block", locate: scanKeyBlock, apply: r.keyBlockApply})
	for i := range shapeRows {
		rows = append(rows, rule{id: shapeRows[i].id, locate: shapeRows[i].scan, apply: r.shapeApply(&shapeRows[i])})
	}
	return append(rows,
		rule{id: "cli-flag-secret", locate: scanCommands, apply: r.commandApply},
		rule{id: "named-secret", locate: scanNames, apply: r.namedApply})
}
