// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas
package redact

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

var profiles = []string{"fast-1", "full-1"}

// eachRedactor runs a test in both profiles, with and without a key.
func eachRedactor(t *testing.T, run func(t *testing.T, r *Redactor)) {
	for _, profile := range profiles {
		for _, key := range [][]byte{nil, []byte(strings.Repeat("k", 32))} {
			r, err := NewProfile(key, profile)
			if err != nil {
				t.Fatal(err)
			}
			t.Run(fmt.Sprintf("%s/keyed=%t", profile, key != nil), func(t *testing.T) { run(t, r) })
		}
	}
}

// TestCollidingKeysKeepEveryEntry (#807): a raw token beside its own marker is
// the pasted comparison of a text and its redacted copy.
func TestCollidingKeysKeepEveryEntry(t *testing.T) {
	token := "ghp" + "_" + synth(12, 36, cAlnum)
	other := "ghp" + "_" + synth(13, 36, cAlnum)
	eachRedactor(t, func(t *testing.T, r *Redactor) {
		redacted := func(s string) string {
			out, _, err := r.String(s)
			if err != nil || out == s {
				t.Fatalf("invalid witness: %v", err)
			}
			return out
		}
		marker, second := redacted(token), redacted(other)
		both := marker + " " + second
		cases := map[string]struct{ in, want map[string]any }{
			"raw beside its marker": {
				map[string]any{token: "raw", marker: "marked", "plain": "x"},
				map[string]any{marker: "marked", marker + "#2": "raw", "plain": "x"}},
			"the next names are taken": {
				map[string]any{token: "raw", marker: "marked", marker + "#2": "two", marker + "#3": "three"},
				map[string]any{marker: "marked", marker + "#2": "two", marker + "#3": "three", marker + "#4": "raw"}},
			// The marker sorts before `ghp_`, so the key that starts with it comes first.
			"two keys that both change": {
				map[string]any{token + " " + second: "a", marker + " " + other: "b"},
				map[string]any{both: "b", both + "#2": "a"}},
			"no collision": {
				map[string]any{token: "raw", other: "raw"},
				map[string]any{marker: "raw", second: "raw"}},
		}
		for name, c := range cases {
			for range 20 { // the order of a Go map changes from run to run
				got, _, err := r.Value(map[string]any{"list": []any{maps.Clone(c.in)}})
				if err != nil || !reflect.DeepEqual(got, map[string]any{"list": []any{c.want}}) {
					t.Fatalf("%s: got %v %v, want %v", name, got, err, c.want)
				}
			}
			again, hits, err := r.Value(maps.Clone(c.want))
			if err != nil || len(hits) != 0 || !reflect.DeepEqual(again, any(c.want)) {
				t.Errorf("%s: a second run changed the names: %v %v", name, again, hits)
			}
		}
	})
}

// A colliding key is read by its own text: the value under a secret name is
// masked whatever name the entry gets.
func TestCollidingKeysKeepTheirRules(t *testing.T) {
	token := "ghp" + "_" + synth(14, 36, cAlnum)
	r := New(nil)
	key, _, _ := r.String(token + " password")
	secret := synth(15, 24, cAlnum)
	got, _, err := r.Value(map[string]any{token + " password": secret, key: "x"})
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(got)
	if strings.Contains(string(encoded), secret) || strings.Contains(string(encoded), token) {
		t.Fatalf("a value or a key is readable: %s", encoded)
	}
}

// Many colliding keys are named in one pass over them (P4).
func TestCollidingKeysAreLinear(t *testing.T) {
	r := New(nil)
	token := "ghp" + "_" + synth(16, 36, cAlnum)
	marker, _, _ := r.String(token)
	const n = 20000
	in := map[string]any{token: "raw", marker: "marked"}
	for i := 2; i < n; i++ {
		in[fmt.Sprintf("%s#%d", marker, i)] = "taken"
	}
	got, _, err := r.Value(in)
	if err != nil || len(got.(map[string]any)) != n || got.(map[string]any)[fmt.Sprintf("%s#%d", marker, n)] != "raw" {
		t.Fatalf("%d entries, want %d: %v", len(got.(map[string]any)), n, err)
	}
}

// fleetTokens are the replayable credentials of the fleet's own services, built
// from the code that issues them (#2235), not from the rows.
func fleetTokens() map[string][2]string {
	return map[string][2]string{
		// The last character of a JWT carries two or four bits of the signature: it
		// is never `-` or `_`. The other tokens can end with one. The gateway
		// takes an OpenBao OIDC token, a signed JWT, in x-api-key.
		"gateway JWT, RS256": {"jwt", jwtShape(121, 480, 341) + "A"},
		"gateway JWT, ES256": {"jwt", jwtShape(122, 300, 85) + "Q"},
		// openbao sdk/helper/consts/token_consts.go, internal/vault/token_store.go
		"OpenBao service token":      {"vault-token", "hvs" + "." + synth(123, 95, cB64URL)},
		"OpenBao root token":         {"vault-token", "hvs" + "." + synth(124, 24, cAlnum)},
		"OpenBao batch token":        {"vault-token", "hvb" + "." + synth(125, 180, cB64URL)},
		"OpenBao recovery token":     {"vault-token", "hvr" + "." + synth(126, 24, cAlnum)},
		"Warden service token":       {"warden-token", "wds" + "." + synth(127, 64, cB64URL)}, // warden core/token_type_service.go
		"Warden older service token": {"warden-token", "cws" + "." + synth(128, 64, cB64URL)},
		"Warden ticket":              {"warden-token", "wdt" + "." + synth(129, 420, cB64URL)}, // warden core/ticket_token.go
		"a last hyphen, OpenBao":     {"vault-token", "hvb" + "." + synth(137, 179, cB64URL) + "-"},
		"a last hyphen, Warden":      {"warden-token", "wds" + "." + synth(138, 63, cB64URL) + "-"},
		"Memoire minted token":       {"memoire-token", "mem" + "_" + synth(130, 64, cHex)}, // memoire services/api/cmd/minttoken
	}
}

// TestFleetTokensWholeSpan: each token is replaced by one marker over its whole
// span, in both profiles, wherever it stands.
func TestFleetTokensWholeSpan(t *testing.T) {
	contexts := []string{"%s", "see %s end", "see %s.", "(%s)", `{"note": "%s"}`, "a\n%s\nb", "`%s`", "https://h.example/p?ref=%s&a=1", "x=%s;"}
	eachRedactor(t, func(t *testing.T, r *Redactor) {
		for name, token := range fleetTokens() {
			rule, value := token[0], token[1]
			want := markerDigest(rule, r.digest(value))
			for _, context := range contexts {
				out, hits, err := r.String(fmt.Sprintf(context, value))
				if err != nil || out != fmt.Sprintf(context, want) || len(hits) != 1 || hits[0] != (Hit{rule, 1}) {
					t.Errorf("%s in %q: %q %v", name, context, out, hits)
				}
			}
			for _, header := range []string{"x-api-key: ", "X-Warden-Token: ", "X-Vault-Token: ", "Authorization: Bearer "} {
				out, _, err := r.String("curl -H '" + header + value + "' https://h.example/v1")
				if err != nil || strings.Contains(out, value[len(value)-8:]) || strings.Contains(out, value[4:12]) || !strings.HasSuffix(out, "' https://h.example/v1") {
					t.Errorf("%s after %q: %q", name, header, out)
				}
			}
			got, _, err := r.Value(map[string]any{"x-api-key": value, value: []any{value}})
			encoded, _ := json.Marshal(got)
			if err != nil || strings.Contains(string(encoded), value[4:12]) {
				t.Errorf("%s in a structured value: %s", name, encoded)
			}
		}
	})
}

type never struct{ rowLocator }

func (never) absent(*document) bool { return true }

// TestLastShapesLeaveWholeValuesWhole: the rows that v12 adds find a token inside
// a value that the rows of v10 mask whole. They must not make the rest readable.
func TestLastShapesLeaveWholeValuesWhole(t *testing.T) {
	more := synth(136, 24, cAlnum)
	texts := []string{"API_TOKEN=%s", `DB_PASSWORD="%s"`, "client_secret: '%s'"}
	fullTexts := []string{"passphrase = %s", "https://h.example/p?token=%s", "https://user:%s@h.example/", "cmd --password %s", `{"masterKey": "%s"}`}
	objects := []func(value string) any{
		func(value string) any { return map[string]any{"passphrase": value} },
		func(value string) any { return map[string]any{"client_secret": value} },
		func(value string) any { return map[string]any{"name": "passphrase", "value": value} },
	}
	eachRedactor(t, func(t *testing.T, r *Redactor) {
		contexts := texts
		if !r.fast {
			contexts = slices.Concat(texts, fullTexts)
		}
		before := *r // the rows of v10: the others never find a candidate
		before.table = slices.Clone(r.table)
		for i := range before.table {
			if ru := &before.table[i]; ru.last || r.fast && ru.id == "jwt" {
				ru.scan, ru.locate = nil, never{}
			}
		}
		readable := func(r *Redactor, in any) bool {
			got, _, err := r.Value(in)
			encoded, _ := json.Marshal(got)
			return err != nil || strings.Contains(string(encoded), more)
		}
		for _, name := range []string{"gateway JWT, ES256", "Warden service token", "Memoire minted token"} {
			token := fleetTokens()[name][1]
			for _, value := range []string{token + ":" + more, more + ":" + token, more + "." + token + "~" + more} {
				inputs := []any{}
				for _, context := range contexts {
					inputs = append(inputs, fmt.Sprintf(context, value))
				}
				for _, object := range objects {
					inputs = append(inputs, object(value))
				}
				hidden := 0
				for _, in := range inputs {
					if readable(&before, in) {
						continue
					}
					hidden++
					if readable(r, in) {
						t.Errorf("%s: v10 masks the whole value, v12 does not: %q", name, in)
					}
				}
				if hidden < len(texts) && (r.fast || !strings.HasPrefix(name, "gateway")) { // full-1 of v10 has the jwt row
					t.Errorf("%s: v10 masks %d values of %d, the test proves little", name, hidden, len(inputs))
				}
			}
		}
	})
}

// TestFindingsAgreeWithHits: the clients refuse a reply whose findings name a rule
// that its hits do not, or count more than they do.
func TestFindingsAgreeWithHits(t *testing.T) {
	seeds := loadCorpus(t)
	for _, profile := range profiles {
		r, err := NewProfile([]byte(strings.Repeat("k", 32)), profile)
		if err != nil {
			t.Fatal(err)
		}
		for i := range seeds {
			if seeds[i].Tier == "perf" {
				continue
			}
			in := seeds[i].text(t)
			_, hits, findings, omitted, err := r.StringFindings(in)
			agree := func(mode string) {
				t.Helper()
				counts := map[string]int{}
				for _, f := range findings {
					counts[f.Rule] += f.Count
				}
				if err != nil || omitted != 0 || !reflect.DeepEqual(hitsFromCounts(counts), hits) {
					t.Errorf("%s %s %s: hits %v, findings %v, %d omitted, %v", profile, seeds[i].ID, mode, hits, findings, omitted, err)
				}
			}
			agree("text")
			var value any
			if json.Unmarshal([]byte(in), &value) != nil {
				continue
			}
			_, hits, findings, omitted, err = r.ValueFindings(value)
			agree("value")
		}
	}
}

func TestFleetTokenNearMisses(t *testing.T) {
	for _, in := range []string{
		"wds." + synth(131, 39, cB64URL), "xwds." + synth(132, 64, cB64URL), "rows.wds.length and cws.example.com",
		"mem_" + synth(133, 39, cHex), "mem_total mem_available_bytes", "xmem_" + synth(134, 64, cHex),
		"eyJhbGciOiJSUzI1NiJ9 alone", "eyJhbGciOiJSUzI1NiJ9.short.x",
	} {
		for _, profile := range profiles {
			if out := v8Redact(t, profile, "see "+in+" end"); out != "see "+in+" end" {
				t.Errorf("%s: %q changed to %q", profile, in, out)
			}
		}
	}
}

// TestGitlabInstancePrefixBound (#2236): a prefix of 32 characters is masked
// with its token. One of 33 stays readable, and the token does not.
func TestGitlabInstancePrefixBound(t *testing.T) {
	token := "glcbt" + "-" + synth(135, 40, cAlnum)
	eachRedactor(t, func(t *testing.T, r *Redactor) {
		for length, kept := range map[int]bool{1: false, 20: false, 31: false, 32: false, 33: true, 34: true, 64: true} {
			prefix := synth(uint32(200+length), length, cAlnum) + "-"
			want := "see " + markerDigest("gitlab-job-token", r.digest(prefix+token)) + " end"
			if kept {
				want = "see " + prefix + markerDigest("gitlab-job-token", r.digest(token)) + " end"
			}
			if out, _, err := r.String("see " + prefix + token + " end"); err != nil || out != want {
				t.Errorf("a prefix of %d: %q, want %q", length, out, want)
			}
		}
	})
}

// newWordCharacters are letters and digits of Unicode 15.1 and 16 that Go's
// tables, Unicode 15, do not have.
var newWordCharacters = []rune{0x1C89, 0xA7CB, 0x10D40, 0x13460, 0x1CCF0, 0x2EBF0}

func TestNewWordCharactersAreBoundaries(t *testing.T) {
	token := "ghp" + "_" + synth(136, 36, cAlnum)
	for _, c := range newWordCharacters {
		if !pyWord(c) {
			t.Fatalf("%U is not a word character", c)
		}
		for _, profile := range profiles {
			if in := string(c) + token; v8Redact(t, profile, in) != in {
				t.Errorf("%s: %U before a token is no boundary", profile, c)
			}
			if out := v8Redact(t, profile, string(c)+" "+token); strings.Contains(out, token) {
				t.Errorf("%s: a token after %U and a space is readable", profile, c)
			}
		}
	}
}
