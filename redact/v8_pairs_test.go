// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package redact

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// v8Inputs is the deterministic boundary set of the v8 shape rows: lengths on
// either side of every threshold, separators, and leading and trailing glue.
func v8Inputs() []string {
	seg := func(seed uint32, n int) string { return synth(seed, n, cB64URL) }
	var bodies []string
	for _, first := range []int{1, 19, 20, 40} {
		for _, n := range []int{0, 1, 16} {
			for _, parts := range []int{1, 2, 3, 4} {
				b := "ghs_" + seg(1, first)
				for p := 0; p < parts; p++ {
					b += "." + seg(uint32(2+p), n)
				}
				bodies = append(bodies, b)
			}
		}
	}
	bodies = append(bodies, "ghs_1234567_"+jwtShape(3, 40, 30), "ghs_1234567_"+jwtShape(3, 40, 30)+".", "ghs_"+synth(4, 36, cAlnum))
	for _, n := range []int{19, 20, 21, 120} {
		bodies = append(bodies, "glcbt-"+seg(5, n), "glcbt-"+seg(5, n)+"."+seg(6, 3)+"."+seg(7, 40), "glcbt-"+seg(5, n)+".")
		for _, pl := range []int{1, 2, 31, 32, 33, 34, 40} {
			pre := synth(8, pl, cLower+"0123456789_-")
			bodies = append(bodies, "x-"+pre+"-glcbt-"+seg(5, n), pre+"-glcbt-"+seg(5, n), "a-b_c-glcbt-"+seg(5, n), "-glcbt-"+seg(5, n), "_-glcbt-"+seg(5, n), "a_glcbt-"+seg(5, n))
		}
	}
	for _, p := range []string{"cfast_", "cfut_", "cfat_", "cfk_", "cfzt_"} {
		for _, n := range []int{39, 40, 41, 48, 60} {
			bodies = append(bodies, p+synth(9, n, cAlnum), p+synth(9, n, cB64URL))
		}
	}
	for _, n := range []int{49, 50, 51, 60} {
		bodies = append(bodies, "AQ."+seg(11, n), "AQ.Ab8RN6"+seg(11, n), "AQ"+seg(11, n))
	}
	for _, n := range []int{19, 20, 21, 43, 44} {
		bodies = append(bodies, "antiphon_cap_"+seg(13, n), "antiphon_cap_[redacted]")
	}
	for _, p := range []string{"sk-ant-usr-", "sk-ant-svc-", "sk-ant-oat01-", "sk-ant-ort01-", "sk-svcacct-", "sk-proj-"} {
		bodies = append(bodies, p+seg(17, 40), p+seg(17, 95))
	}
	lead := []string{"", "x", "_", "-", ".", "α", " ", "\n", "=", "(", `"`}
	tail := []string{"", ".", "-", "_", "α", "é", "=", ")", ".x", ",", ";", "\n", `"`, `\n`}
	var out []string
	for i, b := range bodies {
		for j, l := range lead {
			t := tail[(i+j)%len(tail)]
			out = append(out, l+b+t)
		}
		for _, t := range tail {
			out = append(out, "k "+b+t)
		}
	}
	for _, f := range matrixFormats() {
		for _, c := range matrixContexts() {
			out = append(out, c.wrap(f.value))
		}
	}
	for _, name := range []string{"CREDENTIALS_DIRECTORY", "MY_API_TOKEN_PATH", "SECRET_FILE", "x.token_dir"} {
		for _, v := range []string{"/run/c/u1", "./a/b", "../a", "~/k/t", "/", "/" + synth(9, 54, cB64URL) + "+/==", "/" + synth(9, 70, cAlnum), "/" + synth(9, 32, cAlnum), "/a/" + synth(9, 33, cAlnum), "/a=b", "/a+b", "/run/x,", "/run/x;", "//x//y/"} {
			out = append(out, name+"="+v, "export "+name+"="+v+" ", "--setenv="+name+"="+v)
		}
	}
	out = append(out, strings.Repeat("ghs_"+seg(1, 8)+".", 50), "cfut_"+strings.Repeat("a", 5000), "glcbt-"+strings.Repeat("a.", 3000))
	return out
}

type v8Pair struct {
	In  string `json:"in"`
	Out string `json:"out"`
}

// TestV8PairsDump writes the Go outputs of the boundary set per profile (plain
// mode) for the Python oracle comparison when CAVIAR_V8_PAIRS names a path.
func TestV8PairsDump(t *testing.T) {
	path := os.Getenv("CAVIAR_V8_PAIRS")
	if path == "" {
		t.Skip("CAVIAR_V8_PAIRS not set")
	}
	result := map[string][]v8Pair{}
	for _, profile := range []string{"fast-1", "full-1"} {
		r, err := NewProfile(nil, profile)
		if err != nil {
			t.Fatal(err)
		}
		for _, in := range v8Inputs() {
			out, _, err := r.String(in)
			if err != nil {
				t.Fatal(err)
			}
			result[profile] = append(result[profile], v8Pair{in, out})
		}
	}
	data, _ := json.Marshal(result)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
