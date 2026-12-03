// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package redact

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

// The redact-v8 credential-format matrix. Every value is synthetic: built at
// run time from the documented shape (prefix, length, charset, separators) with
// a fixed pseudo-random walk, never a real credential. No value is a literal in
// the source.

const (
	cAlnum  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	cB64URL = cAlnum + "-_"
	cLower  = "abcdefghijklmnopqrstuvwxyz"
	cHex    = "0123456789abcdef"
)

// synth returns n characters of charset from a deterministic walk keyed by seed.
func synth(seed uint32, n int, charset string) string {
	var b strings.Builder
	x := seed*2654435761 + 1
	for i := 0; i < n; i++ {
		x = x*1664525 + 1013904223
		b.WriteByte(charset[int(x>>16)%len(charset)])
	}
	return b.String()
}

// jwtShape is a three-segment base64url value; the header starts like a JWT's.
func jwtShape(seed uint32, payload, sig int) string {
	return "eyJ" + synth(seed, 33, cB64URL) + "." + synth(seed+1, payload, cB64URL) + "." + synth(seed+2, sig, cB64URL)
}

// matrixFormat is one credential format of the matrix. secret is the part that
// must not survive redaction in any 8-character window; prefixOK lists the
// leading bytes of the value that may stay visible (a prefix or an app id).
type matrixFormat struct {
	name   string
	value  string
	secret string
}

// Shapes are taken from primary sources, not from any rule's regex:
//   - GitHub stateless installation token `ghs_APPID_JWT`, about 520 characters:
//     GitHub Changelog, "Stateless GitHub App installation tokens rolled out".
//   - GitLab CI job token: docs.gitlab.com/ci/jobs/ci_job_token ("Prefix glcbt-,
//     preceded by the instance token prefix if one is configured"; JWT form about
//     800 characters with two `.` separators; legacy form about 30 characters of
//     letters, numbers, `-` and `_`) and merge request !207268 (the instance
//     prefix form `<instance prefix>-glcbt-`).
//   - Cloudflare: developers.cloudflare.com/fundamentals/api/get-started/token-formats
//     (cfk_, cfut_, cfat_: prefix + 40 characters + checksum) and the Access service
//     token page (cfast_: 40 alphanumerics + an 8-character checksum).
func matrixFormats() []matrixFormat {
	mk := func(name, prefix, secret string) matrixFormat {
		return matrixFormat{name: name, value: prefix + secret, secret: secret}
	}
	appID := "1234567"
	ghsJWT := appID + "_" + jwtShape(11, 330, 342) // about 520 characters
	ghsJWTShort := appID + "_" + jwtShape(12, 120, 86)
	ghsJWTLong := appID + "_" + jwtShape(13, 600, 342)
	glJWT := jwtShape(21, 330, 342) // about 800 characters with the prefix
	return []matrixFormat{
		mk("github-stateless-ghs", "ghs_", ghsJWT),
		mk("github-stateless-ghs-short", "ghs_", ghsJWTShort),
		mk("github-stateless-ghs-long", "ghs_", ghsJWTLong),
		mk("github-installation-ghs-classic", "ghs_", synth(31, 36, cAlnum)),
		mk("gitlab-job-jwt", "glcbt-", glJWT),
		mk("gitlab-job-jwt-instance", "mycompanyname-glcbt-", glJWT),
		mk("gitlab-job-legacy", "glcbt-", synth(22, 24, cB64URL)),
		mk("gitlab-job-legacy-instance", "acme-glcbt-", synth(23, 24, cB64URL)),
		mk("cloudflare-access-cfast", "cfast_", synth(41, 40, cAlnum)+synth(42, 8, cHex)),
		mk("cloudflare-user-cfut", "cfut_", synth(43, 40, cAlnum)+synth(44, 8, cHex)),
		mk("cloudflare-account-cfat", "cfat_", synth(45, 40, cAlnum)+synth(46, 8, cHex)),
		mk("cloudflare-global-cfk", "cfk_", synth(47, 40, cAlnum)+synth(48, 8, cHex)),
		mk("gemini-auth-aq", "AQ.Ab8RN6", synth(51, 44, cB64URL)),
		mk("anthropic-usr", "sk-ant-usr-", synth(61, 93, cB64URL)),
		mk("anthropic-svc", "sk-ant-svc-", synth(62, 93, cB64URL)),
		mk("anthropic-oat01", "sk-ant-oat01-", synth(63, 93, cB64URL)+"AA"),
		mk("anthropic-ort01", "sk-ant-ort01-", synth(64, 93, cB64URL)+"AA"),
		mk("openai-svcacct", "sk-svcacct-", synth(71, 58, cB64URL)+"T3BlbkFJ"+synth(72, 58, cB64URL)),
		mk("openai-proj-hyphenated", "sk-proj-", synth(73, 74, cB64URL)+"T3BlbkFJ"+synth(74, 74, cB64URL)),
		mk("antiphon-capability", "antiphon_cap_", synth(81, 43, cB64URL)),
		mk("liaison-letterbox", "lbx1_", synth(82, 32, cB64URL)),
	}
}

type matrixContext struct {
	name string
	wrap func(v string) string
}

func matrixContexts() []matrixContext {
	return []matrixContext{
		{"naked", func(v string) string { return v }},
		{"prose-period", func(v string) string { return "the token is " + v + "." }},
		{"prose-comma", func(v string) string { return "tokens " + v + ", and more" }},
		{"prose-paren", func(v string) string { return "(see " + v + ")" }},
		{"prose-semicolon", func(v string) string { return "a " + v + "; b" }},
		{"prose-quoted", func(v string) string { return `he said "` + v + `" twice` }},
		{"json-string", func(v string) string { return `{"note":"` + v + `","n":1}` }},
		{"bearer-header", func(v string) string { return "Authorization: Bearer " + v }},
		{"url-neutral-query", func(v string) string { return "https://svc.example.test/path?ref=" + v + "&page=2" }},
		{"url-token-query", func(v string) string { return "https://svc.example.test/path?access_token=" + v }},
		{"shell-neutral-name", func(v string) string { return "MY_VALUE=" + v }},
		{"shell-secret-name", func(v string) string { return "MY_API_TOKEN=" + v }},
	}
}

type matrixCell struct {
	Format  string `json:"format"`
	Context string `json:"context"`
	Profile string `json:"profile"`
	Outcome string `json:"outcome"` // caught, partial or miss
}

// classify: miss = no marker; partial = a marker but the prefix or 8 secret
// characters survive in the output; caught = the whole span is masked.
func classify(out, prefix, secret string) string {
	if !strings.Contains(out, "[REDACTED:") {
		return "miss"
	}
	if strings.Contains(out, prefix) {
		return "partial" // the prefix (and any app id) of the whole span survives
	}
	for i := 0; i+8 <= len(secret); i++ {
		if strings.Contains(out, secret[i:i+8]) {
			return "partial"
		}
	}
	return "caught"
}

func runMatrix(t *testing.T) []matrixCell {
	var cells []matrixCell
	for _, profile := range []string{"fast-1", "full-1"} {
		r, err := NewProfile(nil, profile)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range matrixFormats() {
			for _, c := range matrixContexts() {
				out, _, err := r.String(c.wrap(f.value))
				if err != nil {
					t.Fatalf("%s/%s/%s: %v", profile, f.name, c.name, err)
				}
				cells = append(cells, matrixCell{f.name, c.name, profile, classify(out, f.value[:len(f.value)-len(f.secret)], f.secret)})
			}
		}
	}
	return cells
}

// TestV8MatrixDump writes the before/after matrix as JSON when
// CAVIAR_MATRIX_DUMP names a path; it asserts nothing.
func TestV8MatrixDump(t *testing.T) {
	path := os.Getenv("CAVIAR_MATRIX_DUMP")
	if path == "" {
		t.Skip("CAVIAR_MATRIX_DUMP not set")
	}
	data, err := json.MarshalIndent(runMatrix(t), "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestV8MatrixWholeSpan requires every matrix cell to be caught in both profiles:
// the whole credential masked, nothing of its secret part left visible.
func TestV8MatrixWholeSpan(t *testing.T) {
	var failures []string
	for _, cell := range runMatrix(t) {
		if cell.Outcome != "caught" {
			failures = append(failures, fmt.Sprintf("%s %s %s: %s", cell.Profile, cell.Format, cell.Context, cell.Outcome))
		}
	}
	sort.Strings(failures)
	if len(failures) > 0 {
		t.Fatalf("%d cells not caught:\n%s", len(failures), strings.Join(failures, "\n"))
	}
}
