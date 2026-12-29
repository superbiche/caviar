// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas
package redact

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func fastWitnesses() map[string]string {
	body := strings.Repeat("aB3c", 20)
	return map[string]string{
		"aws-access-key":          "AK" + "IA" + strings.Repeat("A7", 8),
		"openai-key":              "sk" + "-" + body,
		"github-token":            "ghp" + "_" + body,
		"github-fine-grained-pat": "github" + "_pat_" + body,
		"gitlab-token":            "glpat" + "-" + body,
		"liaison-letterbox-token": "lbx1" + "_" + body,
		"slack-token":             "xoxb" + "-" + body,
		"google-api-key":          "AI" + "za" + strings.Repeat("A", 35),
		"stripe-key":              "sk" + "_test_" + body,
		"huggingface-token":       "hf" + "_" + body,
		"npm-token":               "npm" + "_" + body,
		"pypi-token":              "pypi" + "-" + body,
		"tailscale-key":           "tskey" + "-" + body,
		"age-secret-key":          "AGE" + "-SECRET-KEY-1" + strings.Repeat("A", 58),
		"grafana-token":           "glsa" + "_" + strings.Repeat("A", 32),
		"env-secret-assignment":   "CAVIAR_API_TOKEN=" + body,
		// redact-v8 rows, built from the documented shapes at run time.
		"github-stateless-token":    "ghs" + "_1234567_" + jwtShape(91, 120, 86),
		"gitlab-job-token":          "glcbt" + "-" + jwtShape(92, 120, 86),
		"cloudflare-token":          "cfut" + "_" + synth(93, 40, cAlnum) + synth(94, 8, cHex),
		"gemini-auth-key":           "AQ" + "." + synth(95, 50, cB64URL),
		"antiphon-capability-token": "antiphon" + "_cap_" + synth(96, 43, cB64URL),
		// redact-v13: credentials of the fleet's own services.
		"jwt":           jwtShape(97, 120, 86),
		"vault-token":   "hvs" + "." + synth(98, 95, cB64URL),
		"warden-token":  "wds" + "." + synth(99, 64, cB64URL),
		"memoire-token": "mem" + "_" + synth(100, 64, cHex),
	}
}

func TestFastProfileSelectedRulesAndObservations(t *testing.T) {
	key := sha256.Sum256([]byte("caviar-fast-profile-test-key"))
	for _, keyed := range []bool{false, true} {
		var material []byte
		if keyed {
			material = key[:]
		}
		fast, err := NewProfile(material, "fast-1")
		if err != nil {
			t.Fatal(err)
		}
		full := New(material)
		for id, witness := range fastWitnesses() {
			t.Run(id+map[bool]string{false: "/plain", true: "/keyed"}[keyed], func(t *testing.T) {
				in := "before " + witness + " after"
				expected, hits, err := full.String(in)
				if err != nil || len(hits) != 1 || hits[0].Rule != id {
					t.Fatal("invalid synthetic witness")
				}
				got, actual, err := fast.String(in)
				if err != nil || got != expected || !reflect.DeepEqual(actual, hits) {
					t.Fatal("selected-rule parity failed")
				}
				twice, more, err := fast.String(got)
				if err != nil || twice != got || len(more) != 0 {
					t.Fatal("profile is not idempotent")
				}
				value := map[string]any{"password": witness, "token": map[string]any{"default": witness, "example": witness, "unknown": witness}, "number": json.Number("123456789")}
				_, structured, err := fast.Value(value)
				if err != nil || len(structured) != 1 || structured[0].Rule != id || structured[0].Count != 4 {
					t.Fatal("structural receivers re-enabled or selected rule lost")
				}
				if keyed {
					observed, observedHits, findings, omitted, err := fast.StringFindings(in)
					if err != nil || observed != got || !reflect.DeepEqual(observedHits, actual) || len(findings) != 1 || findings[0].Rule != id || omitted != 0 {
						t.Fatal("observation profile differs")
					}
					_, valueHits, valueFindings, omitted, err := fast.ValueFindings(map[string]any{"password": witness, "token": map[string]any{"default": witness}})
					if err != nil || len(valueHits) != 1 || valueHits[0].Rule != id || valueHits[0].Count != 2 || len(valueFindings) != 1 || valueFindings[0].Count != 2 || omitted != 0 {
						t.Fatal("structured observation profile differs")
					}

				}
				// A positive vector for every selected row must discriminate its removal.
				clone := *fast
				clone.table = nil
				for _, row := range fast.table {
					if row.id != id {
						clone.table = append(clone.table, row)
					}
				}
				out, _, err := clone.String(in)
				if err != nil || out == got {
					t.Fatal("row-disable mutant escaped")
				}
			})
		}
	}
}

// profileURIFixture consumes only verified plaintext materialized under ignored tmp/.
func profileURIFixture(t *testing.T) string {
	t.Helper()
	metadata, err := os.ReadFile("../fixtures/profile-uri.manifest.json")
	if err != nil {
		t.Fatal("read encoded profile fixture manifest")
	}
	var pin struct {
		SHA256 string `json:"decoded_sha256"`
		Bytes  int    `json:"decoded_bytes"`
	}
	if json.Unmarshal(metadata, &pin) != nil || len(pin.SHA256) != 64 || pin.Bytes <= 0 {
		t.Fatal("invalid profile fixture manifest")
	}
	raw, err := os.ReadFile("../tmp/fixtures/profile-uri.txt")
	if err != nil {
		t.Fatal("materialize profile fixture with scripts/prepare.py first")
	}
	if len(raw) != pin.Bytes || fmt.Sprintf("%x", sha256.Sum256(raw)) != pin.SHA256 {
		t.Fatal("profile fixture identity mismatch")
	}
	return string(raw)
}

func TestFastProfileOmittedReceiversAndBenignCode(t *testing.T) {
	fast, _ := NewProfile(nil, "fast-1")
	cases := []string{
		"NAME=<redacted>",
		profileURIFixture(t), "sampled_token_ids = ordinaryidentifier",
		"262144-token contexts", "Authorization: Bearer ordinaryidentifier",
		`{"password":"ordinaryidentifier"}`,
		"mysql -pordinaryidentifier", "-----BEGIN PRIVATE " + "KEY-----\nnonsecret\n-----END PRIVATE " + "KEY-----",
	}
	for i, in := range cases {
		out, hits, err := fast.String(in)
		if err != nil || out != in || len(hits) != 0 {
			t.Fatalf("omission/benign vector %d changed", i)
		}
	}
	value := map[string]any{"password": "ordinaryidentifier", "token": map[string]any{"default": "ordinaryidentifier", "examples": []any{"ordinaryidentifier"}, "other": "ordinaryidentifier"}, "secret": json.Number("123456789")}
	before, _ := json.Marshal(value)
	out, hits, err := fast.Value(value)
	after, _ := json.Marshal(out)
	if err != nil || len(hits) != 0 || string(before) != string(after) {
		t.Fatal("hidden structured secret receiver active")
	}
}

func TestProfileIdentityAndRefusal(t *testing.T) {
	if _, err := NewProfile(nil, "unknown"); !errors.Is(err, ErrProfile) {
		t.Fatal("unknown profile accepted")
	}
	full, _ := ProfileDigest("full-1", "source-a")
	fast, _ := ProfileDigest("fast-1", "source-a")
	changed, _ := ProfileDigest("fast-1", "source-b")
	if full == fast || fast == changed || full != FullProfileDigest("source-a") {
		t.Fatal("profile identity alias")
	}
	a, _ := ProfileDescriptor("fast-1", "source-a")
	whole, _ := ProfileDescriptor("full-1", "source-a")
	left := whole["ordered_rules"].([]string)
	selected := a["ordered_rules"].([]string)
	if selected[len(selected)-1] != "jwt" || slices.Index(selected, "jwt") != len(selected)-1 {
		t.Fatal("fast-1 reads jwt once, after every other row")
	}
	for _, id := range selected[:len(selected)-1] { // an ordered subset of full-1
		at := slices.Index(left, id)
		if at < 0 || structuralRules[id] {
			t.Fatalf("%s: not in full-1, or it reads the text around a credential", id)
		}
		left = left[at+1:]
	}
	a["ordered_rules"].([]string)[0] = "modified"
	b, _ := ProfileDescriptor("fast-1", "source-a")
	if b["ordered_rules"].([]string)[0] == "modified" {
		t.Fatal("descriptor aliases policy")
	}
}

// redact-v8 (task 944) retunes the former declared false positive: a bare path on
// a directory-named variable stays readable in both profiles, while the same name
// with a non-path value still takes the assignment row identically in both.
func TestFastAssignmentPathNameRetune(t *testing.T) {
	fast, _ := NewProfile(nil, "fast-1")
	input := "--setenv=CREDENTIALS_DIRECTORY=/run/user/1000/caviar"
	for _, r := range []*Redactor{New(nil), fast} {
		if out, hits, err := r.String(input); err != nil || out != input || len(hits) != 0 {
			t.Fatal("path-valued directory variable was redacted")
		}
	}
	secret := "CREDENTIALS_DIRECTORY=" + strings.Repeat("aB3c", 6)
	expected, hits, err := New(nil).String(secret)
	actual, got, e := fast.String(secret)
	if err != nil || e != nil || expected == secret || actual != expected || !reflect.DeepEqual(got, hits) || len(hits) != 1 || hits[0].Rule != "env-secret-assignment" {
		t.Fatal("assignment row lost its non-path vector or the profiles diverge")
	}
}

func TestFastAssignmentDoesNotEnableStructuralReceivers(t *testing.T) {
	fast, _ := NewProfile(nil, "fast-1")
	body := strings.Repeat("aB3c", 20)
	assignment := "CAVIAR_API_TOKEN=" + body
	expected, hits, err := New(nil).String(assignment)
	if err != nil || len(hits) != 1 || hits[0].Rule != "env-secret-assignment" {
		t.Fatal("invalid assignment witness")
	}
	input := map[string]any{"token": body, "secret": json.Number("123456789"), "record": assignment}
	actual, got, err := fast.Value(input)
	want := map[string]any{"token": body, "secret": json.Number("123456789"), "record": expected}
	if err != nil || !reflect.DeepEqual(actual, want) || !reflect.DeepEqual(got, hits) {
		t.Fatal("assignment row enabled a structural receiver")
	}
	for _, kept := range []string{"CAVIAR_API_TOKEN=" + strings.Repeat("x", 40), "CAVIAR_API_TOKEN=os.environ.get(" + `"CONFIG_SLOT"` + ")"} {
		out, found, err := fast.String(kept)
		if err != nil || out != kept || len(found) != 0 {
			t.Fatal("assignment placeholder/reference keep changed")
		}
	}
}

// The former omission vector is now selected; its effective bytes are retained.
func TestFastFormerAssignmentOmissionNowSelected(t *testing.T) {
	in := "PASSWORD=ordinaryidentifier"
	fast, _ := NewProfile(nil, "fast-1")
	full := New(nil)
	got, hits, err := fast.String(in)
	want, fullHits, fullErr := full.String(in)
	if err != nil || fullErr != nil || got == in || got != want || len(hits) != 1 || len(fullHits) != 1 || hits[0].Rule != "env-secret-assignment" {
		t.Fatal("former assignment omission not selected consistently")
	}
}
