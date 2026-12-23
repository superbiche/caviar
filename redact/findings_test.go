// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas
package redact

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func findingKeyForTest() []byte {
	digest := sha256.Sum256([]byte("caviar-observation-key-fixture"))
	return digest[:]
}
func syntheticValue(i int) string {
	d := sha256.Sum256([]byte(fmt.Sprintf("caviar-observation-test-%d", i)))
	return hex.EncodeToString(d[:20])
}

func TestFindingsKeepOutputAndFullHMAC(t *testing.T) {
	key := findingKeyForTest()
	r := New(key)
	value := syntheticValue(0)
	input := "Authorization: Bearer " + value
	want, hits, err := r.String(input)
	if err != nil {
		t.Fatal("baseline failed")
	}
	out, got, findings, omitted, err := r.StringFindings(input)
	if err != nil || out != want || !reflect.DeepEqual(hits, got) || len(findings) != 1 || omitted != 0 {
		t.Fatal("observation parity failed")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(value))
	if findings[0].Fingerprint != "hmac-sha256:v1:"+hex.EncodeToString(mac.Sum(nil)) {
		t.Fatal("full fingerprint mismatch")
	}
	if strings.Contains(findings[0].Fingerprint, value) || findings[0].Count != 1 {
		t.Fatal("finding custody mismatch")
	}
	again, _, f, n, e := r.StringFindings(out)
	if e != nil || again != out || len(f) != 0 || n != 0 {
		t.Fatal("existing marker reported as new finding")
	}
}

func TestOnlyAppliedSpansBecomeFindings(t *testing.T) {
	r := New(findingKeyForTest()).recorder()
	first := r.captureSpan(0, 10, "test-first", syntheticValue(1))
	overlap := r.captureSpan(2, 5, "test-overlap", syntheticValue(2))
	_, counts := r.applySpans(&document{s: strings.Repeat("a", 12)}, []span{first, overlap}, noOwned)
	got, n := r.findings()
	if counts["test-first"] != 1 || counts["test-overlap"] != 0 || len(got) != 1 || got[0].Rule != "test-first" || n != 0 {
		t.Fatal("discarded candidate escaped")
	}
}

func TestFindingMetadataBoundReportsOmissions(t *testing.T) {
	var input strings.Builder
	for i := 0; i < 800; i++ {
		input.WriteString("Authorization: Bearer " + syntheticValue(i) + "\n")
	}
	_, hits, findings, omitted, err := New(findingKeyForTest()).StringFindings(input.String())
	if err != nil || len(findings) > 256 || omitted == 0 {
		t.Fatal("metadata bound failed")
	}
	total, reported := 0, omitted
	for _, h := range hits {
		total += h.Count
	}
	for _, f := range findings {
		reported += f.Count
	}
	if total != reported {
		t.Fatal("omission accounting failed")
	}
}

func TestFindingCallsDoNotMutateSharedRedactor(t *testing.T) {
	r := New(findingKeyForTest())
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _, findings, _, err := r.StringFindings("Authorization: Bearer " + syntheticValue(i))
			if err != nil || len(findings) != 1 {
				t.Error("concurrent finding failed")
			}
		}(i)
	}
	wg.Wait()
	if r.observations != nil {
		t.Fatal("shared state mutated")
	}
	if _, _, _, _, err := New(nil).StringFindings("ordinary"); err != ErrFindingsKey {
		t.Fatal("unkeyed finding allowed")
	}
}

func TestStructuredFindingsMatchValueSemantics(t *testing.T) {
	r := New(findingKeyForTest())
	input := map[string]any{"password": syntheticValue(3), "ordinary": true}
	want, hits, err := r.Value(input)
	if err != nil {
		t.Fatal("baseline failed")
	}
	out, got, findings, n, err := r.ValueFindings(input)
	if err != nil || !reflect.DeepEqual(want, out) || !reflect.DeepEqual(hits, got) || len(findings) != 1 || n != 0 {
		t.Fatal("structured observation parity")
	}
}

func TestFindingByteNormalizationVectors(t *testing.T) {
	key := findingKeyForTest()
	r := New(key)
	fingerprint := func(value string) string {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(value))
		return "hmac-sha256:v1:" + hex.EncodeToString(mac.Sum(nil))
	}
	numeric := "123456789012345678901234567890"
	escaped := "F1x9\"Q7\\z4suffix"
	encoded, e := json.Marshal(escaped)
	if e != nil {
		t.Fatal("synthetic encoding")
	}
	pem := "-----BEGIN " + "PRIVATE KEY-----\n" + strings.Repeat("A", 64) + "\n-----END " + "PRIVATE KEY-----"
	cases := []struct{ input, rule, bytes string }{
		{`{"api_key":` + numeric + `}`, "json-secret-field", numeric},
		{`{"password":` + string(encoded) + `}`, "json-secret-field", string(encoded[1 : len(encoded)-1])},
		{"https://synthetic-user:" + syntheticValue(21) + "@example.invalid/path", "url-credentials", syntheticValue(21)},
		{pem, "pem-block", pem},
	}
	for _, tc := range cases {
		out, hits, findings, n, err := r.StringFindings(tc.input)
		baseline, want, baseErr := r.String(tc.input)
		if err != nil || baseErr != nil || out != baseline || !reflect.DeepEqual(hits, want) || len(findings) != 1 || n != 0 || findings[0].Rule != tc.rule || findings[0].Fingerprint != fingerprint(tc.bytes) {
			t.Fatal("text normalization vector failed: " + tc.rule)
		}
	}
	for _, value := range []any{json.Number(numeric), escaped, json.Number("1.23456789e-9")} {
		_, _, findings, n, err := r.ValueFindings(map[string]any{"password": value})
		secret := escaped
		if number, ok := value.(json.Number); ok {
			secret = number.String()
			if secret == "1.23456789e-9" {
				secret = "1.23456789e-09"
			}
		}
		if err != nil || len(findings) != 1 || n != 0 || findings[0].Fingerprint != fingerprint(secret) {
			t.Fatal("structured normalization vector failed")
		}
	}
}
