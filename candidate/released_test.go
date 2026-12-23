// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	released "github.com/superbiche/caviar/redact"
)

// TestCandidateIsTheReleasedEngine compares the candidate with the released
// engine beside it, on dense random texts: outputs, hits, findings, errors and
// structured values are the same for both released profiles. The test goes away
// with the released engine when the candidate replaces it.
func TestCandidateIsTheReleasedEngine(t *testing.T) {
	rng, pieces, key := newTestRand(0x5e1), needlePieces(), []byte("0123456789abcdef")
	for _, profile := range []string{"fast-1", "full-1"} {
		for _, k := range [][]byte{key, nil} {
			was, err := released.NewProfile(k, profile)
			if err != nil {
				t.Fatal(err)
			}
			now, err := NewProfile(k, profile)
			if err != nil {
				t.Fatal(err)
			}
			for i := range 8000 {
				s := rng.text(pieces, 1+i%40)
				a, ah, ae := was.String(s)
				b, bh, be := now.String(s)
				if a != b || (ae == nil) != (be == nil) || !sameJSON(t, ah, bh) {
					t.Fatalf("%s: %q\n released  %q %v\n candidate %q %v", profile, s, a, ah, b, bh)
				}
				if k != nil {
					a, ah, af, ao, ae := was.StringFindings(s)
					b, bh, bf, bo, be := now.StringFindings(s)
					if a != b || ao != bo || (ae == nil) != (be == nil) || !sameJSON(t, ah, bh) || !sameJSON(t, af, bf) {
						t.Fatalf("%s: findings of %q differ", profile, s)
					}
				}
				if i%4 == 0 {
					raw, err := json.Marshal(map[string]any{"text": s, rng.text(pieces, 1): s, "list": []any{s, i, nil, map[string]any{"token": s}}})
					if err != nil {
						t.Fatal(err)
					}
					a, ah, ae := was.JSON(raw)
					b, bh, be := now.JSON(raw)
					if !bytes.Equal(a, b) || (ae == nil) != (be == nil) || !sameJSON(t, ah, bh) {
						t.Fatalf("%s: structured %s differs", profile, raw)
					}
				}
			}
		}
	}
}

// sameJSON compares values of the two packages' own types.
func sameJSON(t *testing.T, a, b any) bool {
	t.Helper()
	x, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	y, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return reflect.DeepEqual(x, y)
}
