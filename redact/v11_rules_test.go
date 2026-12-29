// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

import (
	"strings"
	"testing"
)

// v11Profiles are both profiles under the test key. Every value here is synthetic.
func v11Profiles(t *testing.T) map[string]*Redactor {
	t.Helper()
	out := map[string]*Redactor{}
	for _, name := range []string{"full-1", "fast-1"} {
		r, err := NewProfile([]byte(strings.Repeat("k", 32)), name)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = r
	}
	return out
}

// v11Case is a text and the values that one rule replaces in it; none when the
// text stays as it is.
type v11Case struct {
	in     string
	rule   string
	values []string
}

func checkV11(t *testing.T, r *Redactor, c v11Case) {
	t.Helper()
	want := c.in
	for _, v := range c.values {
		want = strings.Replace(want, v, r.marker(c.rule, v), 1)
	}
	out, hits, err := r.String(c.in)
	if err != nil || out != want || sumHits(hits) != len(c.values) {
		t.Errorf("%q\n got  %q %v %v\n want %q", c.in, out, hits, err, want)
		return
	}
	if again, _, _ := r.String(out); again != out {
		t.Errorf("not idempotent: %q", c.in)
	}
}

// TestNoBreakSpaceBeforeColon (#3503): French puts U+00A0 or U+202F between a
// name and its colon.
func TestNoBreakSpaceBeforeColon(t *testing.T) {
	r, v := v11Profiles(t)["full-1"], "k7"+synth(21, 14, cAlnum)+"Q2"
	place := func(form, blank string) string { // ~ is the blank, @ the value
		return strings.NewReplacer("~", blank, "@", v).Replace(form)
	}
	colon := []string{"Mot de passe~: @", "Mot de passe~:~@", "Votre mot de passe~: `@`", "password~: @", "password~: \"@\"", `"Mot de passe"~: "@"`, "API key~: @", "DB_PASS~=~@", "'passphrase'~=>~'@'", "Mot de passe~: @~;"}
	for _, blank := range []string{"\u00a0", "\u202f", "\u00a0 ", " \u202f\u00a0"} {
		for _, form := range colon {
			checkV11(t, r, v11Case{place(form, blank), "named-secret", []string{v}})
		}
	}
	for _, blank := range []string{"\u00a0", "\u202f"} {
		for _, form := range []string{"Mot de passe~est~@", "| password~|~@~|", "password~: string~=~\"@\"", "password~||~'@'", "define(~'DB_PASS',~'@')", "setPassword(~'@')", "--admin-pass~@", "name:~\"DB_PASS\"\nvalue: @"} {
			checkV11(t, r, v11Case{place(form, blank), "named-secret", []string{v}})
		}
		for _, form := range []string{"Mot de passe~: oublié ?", "Mot de passe~: $HOME", "Mot de passe~", "Mot de passe~:~", "nextPageToken~: @", "Le mot de passe~@", "password~== @", "Token~: 12~000"} {
			checkV11(t, r, v11Case{in: place(form, blank)})
		}
	}
	// Another space of Unicode is no blank there.
	checkV11(t, r, v11Case{in: place("Mot de passe~: @", "\u2003")})
}

// TestSecondGluedFlag (#3504): after a `-p` that asks for the password, the
// next word can be the flag that gives it.
func TestSecondGluedFlag(t *testing.T) {
	r, v := v11Profiles(t)["full-1"], "Zebra79"+synth(23, 8, cAlnum)
	for _, command := range []string{"mysql", "mysqldump", "mariadb", "mariadb-admin"} {
		for _, form := range []string{"C -p -p'@' shop", `C -p -p"@" shop`, "C -p -p@ shop", "C -p \t -p'@'", "C -u root -p -p'@' shop", "C -p -p -p'@' shop", "C -p shop -p'@'", "sudo C -p \\\n -p'@' shop", "(C -p -p'@')"} {
			checkV11(t, r, v11Case{strings.NewReplacer("C", command, "@", v).Replace(form), "cli-flag-secret", []string{v}})
		}
		for _, form := range []string{"C -p shop", "C -p -p shop", "C -p -u root shop", "C -p -pshop", "C -p; echo -p'@'", "C -p | tee -p'@'"} {
			checkV11(t, r, v11Case{in: strings.NewReplacer("C", command, "@", v).Replace(form)})
		}
	}
}

// TestSignedLinkInCode (#3505): inline code ends the value of a parameter, so a
// link that stays masked leaves the text after it as it is.
func TestSignedLinkInCode(t *testing.T) {
	r, sig := v11Profiles(t)["full-1"], synth(25, 64, "0123456789abcdef")
	for _, form := range []string{"`@`", "Open `@` now.", "``@``", "`curl '@'`"} {
		for _, link := range []string{"https://h.example/o?X-Amz-Expires=7200&X-Amz-Signature=", "https://h.example/p?sig="} {
			checkV11(t, r, v11Case{strings.Replace(form, "@", link+sig, 1), "signed-url-param", []string{sig}})
		}
	}
}

// TestLinkSignature (#3505): a short-lived link stays readable when its
// signature has the form of one, 64 hexadecimal digits or more.
func TestLinkSignature(t *testing.T) {
	for name, r := range v11Profiles(t) {
		for i, link := range signedLinks()[:2] {
			param, short := []string{"X-Amz-Signature=", "X-Goog-Signature="}[i], linkFor(link, "900")
			head, sig, _ := strings.Cut(short, param)
			for _, good := range []string{sig, sig[:64], strings.ToUpper(sig), sig + sig, sig + ").", sig + "|"} {
				checkV11(t, r, v11Case{in: head + param + good})
			}
			if name == "fast-1" {
				continue
			}
			secret := "k7" + synth(27, 60, cAlnum) + "Q2"
			for _, bad := range []string{sig[:63], sig[:20], secret, sig[:63] + "g", sig[:64] + "-" + sig[:8]} {
				out := v8String(t, r, head+param+bad)
				if strings.Contains(out, bad) {
					t.Errorf("a signature of another form is readable: %q", out)
				}
				// Nothing else stays readable either: the link is masked as any other.
				if _, token, ok := strings.Cut(short, "X-Amz-Security-Token="); ok && strings.Contains(out, token[:40]) {
					t.Errorf("the token of a link without a signature is readable: %q", out)
				}
			}
			// Without a signature, or with the one of the other service.
			for _, tail := range []string{"", "X-Goog-Signature=" + sig} {
				if _, token, ok := strings.Cut(short, "X-Amz-Security-Token="); ok && strings.Contains(v8String(t, r, head+tail), token[:40]) {
					t.Errorf("the token of a link without its signature is readable: %q", head+tail)
				}
			}
		}
	}
}

// masksOf are values that Hermes Agent, a log or Caviar masked before.
func masksOf() []string {
	out := []string{"***", "********", "[REDACTED]", "[redacted]", "[FILTERED]", "[MASKED]", "[HIDDEN]", "[REDACTED PRIVATE KEY]", "«redacted:secret-source»", "«redacted-secret»", "«redacted-vault-secret»",
		`\u00abredacted:secret-source\u00bb`, `\u00ABredacted:sk-\u2026\u00BB`, "[REDACTED:env-secret-assignment:0123abcd]", "[REDACTED: env-secret-assignment 0123abcd]"}
	for _, label := range hermesLabels {
		out = append(out, "«redacted:"+label+"…»")
	}
	return out
}

// TestMasksStay (#2383): no row masks a value that is a mask, in both profiles.
func TestMasksStay(t *testing.T) {
	for _, r := range v11Profiles(t) {
		for _, m := range masksOf() {
			for _, form := range []string{"A_API_KEY=@", "a_token: @", "export DB_PASSWORD='@'", `API_SECRET="@"`, "A_API_KEY=@, B_TOKEN=@;", "f(API_TOKEN=@)", "I set API_TOKEN=@.", "DB_PASS=@", `{"api_key": "@"}`, `{"auth": {"value": "@"}}`,
				"tool --token @ run", "curl -u me:@ https://h.example", "mysql -p'@' shop", "X-Api-Key: @", "| password | @ |"} {
				checkV11(t, r, v11Case{in: strings.ReplaceAll(form, "@", m)})
			}
			in := map[string]any{"api_key": m, "auth": map[string]any{"value": m}, "env": []any{map[string]any{"name": "DB_PASS", "value": m}}}
			if out, hits, err := r.Value(in); err != nil || len(hits) != 0 || !sameValue(t, in, out) {
				t.Errorf("a mask in a value is masked again: %q %v %v", m, hits, err)
			}
		}
	}
}

func sameValue(t *testing.T, a, b any) bool {
	t.Helper()
	return marshalJSON(t, a) == marshalJSON(t, b)
}

// TestMaskLookalikes (#2383): a text that only looks like a mask can hold a
// credential, and a credential beside a mask is still one.
func TestMaskLookalikes(t *testing.T) {
	v := "k7" + synth(29, 14, cAlnum) + "Q2"
	for _, r := range v11Profiles(t) {
		for _, form := range []string{"«redacted:@»", "«redacted:@…»", "«redacted:ghp_@…»", "«redacted:ghp_…@»", "«redacted-@»", "«redacted-secret@»", "«redacted:secret-source»@", "@«redacted:secret-source»", "***@", "********@", "@********",
			"[REDACTED]@", "[@]", "«redacted:zz_…»", `\u00abredacted:@\u00bb`} {
			value := strings.ReplaceAll(form, "@", v)
			checkV11(t, r, v11Case{`A_API_KEY="` + value + `"`, "env-secret-assignment", []string{value}})
			if value[0] != '\\' && value[0] != '[' { // a value without quotes ends at a backslash
				checkV11(t, r, v11Case{"A_API_KEY=" + value, "env-secret-assignment", []string{value}})
			}
		}
		for _, m := range masksOf() {
			checkV11(t, r, v11Case{"A_API_KEY=" + m + "\nB_API_KEY=" + v + "\nC_TOKEN='" + m + "'", "env-secret-assignment", []string{v}})
		}
	}
}
