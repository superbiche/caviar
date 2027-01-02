// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas
package redact

import (
	"regexp"
	"strings"
	"testing"
)

// urlOf builds a credentialed URL at run time, so no literal URL with embedded
// credentials sits in the source.
func urlOf(scheme, user, password, rest string) string {
	return scheme + "://" + user + ":" + password + "@" + rest
}

// v8Redact runs one profile in plain mode and returns the output.
func v8Redact(t *testing.T, profile, in string) string {
	t.Helper()
	r, err := NewProfile(nil, profile)
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := r.String(in)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestV8ShapeNegatives: near-miss shapes of the v8 rows stay readable.
func TestV8ShapeNegatives(t *testing.T) {
	seg := func(n int) string { return synth(uint32(n), n, cB64URL) }
	cases := map[string]string{
		"ghs no dots (app id and one segment)": "x ghs_1234567_" + seg(40) + " y",
		"ghs short segments":                   "x ghs_1234567.abc.def.ghi y",
		"ghs identifier chain":                 "see ghs_token.value.field here",
		"glcbt below 20":                       "x glcbt-" + seg(19) + " y",
		"cloudflare 39":                        "x cfut_" + synth(1, 39, cAlnum) + " y",
		"cloudflare other prefix":              "x cfzt_" + synth(1, 48, cAlnum) + " y",
		"cloudflare inside word":               "xcfut_" + synth(1, 48, cAlnum) + " y",
		"gemini AQ short":                      "x AQ." + seg(49) + " y",
		"gemini inside word":                   "xAQ." + seg(60) + " y",
		"antiphon already redacted":            "antiphon_cap_[redacted] stays",
		"antiphon below 20":                    "antiphon_cap_" + seg(19) + " y",
		"antiphon inside identifier":           "my_antiphon_cap_" + seg(43) + " y",
		"cloudflare cfk 39":                    "x cfk_" + synth(2, 39, cAlnum) + " y",
		"cloudflare near miss cfzk":            "x cfzk_" + synth(2, 48, cAlnum) + " y",
		"antiphon 19 near miss":                "x antiphon_cap_" + synth(3, 19, cB64URL) + " y",
		"glcbt inside a word":                  "xglcbt-" + seg(30) + " y",
	}
	for name, in := range cases {
		for _, profile := range []string{"fast-1", "full-1"} {
			if out := v8Redact(t, profile, in); strings.Contains(out, "[REDACTED:") && !strings.Contains(in, "[redacted]") {
				t.Errorf("%s/%s: unexpected redaction: %q", name, profile, out)
			}
		}
	}
}

// TestV8FalsePositives (task 944): documentation templates and path-valued
// directory variables stay readable; real values with the same keys do not.
func TestV8FalsePositives(t *testing.T) {
	readable := []string{
		"systemd-run --user --setenv=CREDENTIALS_DIRECTORY=/run/user/1000/credentials/unit.service/ cmd",
		"CREDENTIALS_DIRECTORY=/run/credentials/unit.service",
		"export CREDENTIALS_DIRECTORY=/run/credentials/x1",
		"MY_SECRET_FILE=/etc/secrets/key1",
		"TOKEN_PATH=~/cfg/token1",
		"CREDENTIALS_DIRECTORY=\"/run/credentials/unit\"", // in quotes since redact-v14 (setting)
		"url " + urlOf("http", "USER", "PASS", "HOST:PORT/path"),
		"url " + urlOf("postgres", "USER", "PASSWORD", "HOST/db"),
		"url " + urlOf("ftp", "admin", "SECRET", "host/x"),
	}
	for _, in := range readable {
		for _, profile := range []string{"fast-1", "full-1"} {
			if profile == "fast-1" && strings.Contains(in, "://") {
				continue // fast-1 has no url-credentials row
			}
			if out := v8Redact(t, profile, in); out != in {
				t.Errorf("%s: %q changed to %q", profile, in, out)
			}
		}
	}
	redacted := []string{
		"CREDENTIALS_DIRECTORY=abc123XYZ789",
		"MY_API_TOKEN=/abc/def+ghi123==",
		"MY_API_TOKEN_PATH=/" + synth(9, 54, cB64URL) + "+/==", // review round 1: a slash-led opaque value under a path-like name
		"CREDENTIALS_DIRECTORY=/" + synth(10, 40, cAlnum),      // one segment over 32 characters
		"url " + urlOf("http", "USER", "realPass9", "HOST:PORT/path"),
		"url " + urlOf("http", "admin", "password", "host/x"),
	}
	for _, in := range redacted {
		out := v8Redact(t, "full-1", in)
		if !strings.Contains(out, "[REDACTED:") {
			t.Errorf("full-1: %q was not redacted", in)
		}
	}
}

// TestV8SourceFaithfulWholeSpan: each documented v8 shape (see the sources
// cited above matrixFormats, independent of the rows' regexes) is replaced by
// exactly one marker, byte for byte, with its surroundings untouched.
func TestV8SourceFaithfulWholeSpan(t *testing.T) {
	marker := regexp.MustCompile(`^\[REDACTED:[a-z0-9-]+:[0-9a-f]{8}\]$`)
	want := map[string]string{
		"github-stateless-ghs":       "github-stateless-token",
		"gitlab-job-jwt":             "gitlab-job-token",
		"gitlab-job-jwt-instance":    "gitlab-job-token",
		"gitlab-job-legacy":          "gitlab-job-token",
		"gitlab-job-legacy-instance": "gitlab-job-token",
		"cloudflare-access-cfast":    "cloudflare-token",
		"cloudflare-global-cfk":      "cloudflare-token",
		"gemini-auth-aq":             "gemini-auth-key",
		"antiphon-capability":        "antiphon-capability-token",
	}
	for _, f := range matrixFormats() {
		rule, ok := want[f.name]
		if !ok {
			continue
		}
		for _, profile := range []string{"fast-1", "full-1"} {
			out := v8Redact(t, profile, "see "+f.value+" end")
			if !strings.HasPrefix(out, "see ") || !strings.HasSuffix(out, " end") {
				t.Fatalf("%s/%s: surroundings changed: %q", f.name, profile, out)
			}
			mid := out[len("see ") : len(out)-len(" end")]
			if !marker.MatchString(mid) || !strings.HasPrefix(mid, "[REDACTED:"+rule+":") {
				t.Errorf("%s/%s: not one %s marker over the whole span: %q", f.name, profile, rule, mid)
			}
		}
	}
}

// TestV8PathValueMatchesV7 (B4): a bare value that is not a whole path is
// masked exactly as under redact-v7, whatever the name; only whole paths are
// exempt. The v7 expectation is "the value is masked" (env-secret-assignment).
func TestV8PathValueMatchesV7(t *testing.T) {
	for _, in := range []string{
		"MY_API_TOKEN_PATH=/" + synth(9, 54, cB64URL) + "+/==",
		"SECRET_FILE=/" + synth(14, 40, cAlnum) + "==",
		"MY_TOKEN_DIR=/" + synth(15, 80, cAlnum),
	} {
		out := v8Redact(t, "full-1", in)
		if !strings.Contains(out, "[REDACTED:env-secret-assignment:") {
			t.Errorf("%q: not masked by env-secret-assignment: %q", in, out)
		}
	}
}
