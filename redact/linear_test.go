// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// Linear-time regression (docs/RULES.md, "Time").
//
// Each case is an adversarial run of a row's candidate prefix or of its near
// miss, repeated to a size: the input a scan that restarts at every position
// of a run would take quadratic time on. Every value is synthetic.
//
// TestLinearAdversarialRuns fails when the best of three calls on the 300 KB
// run exceeds linearBoundMs (four times the contract's 500 ms per-seed bound,
// a margin for a loaded box: Caviar 0.5.0 took about 200 s on the 300 KB
// `ghs_` run), or when a 300 KB run above linearGrowthFloorMs grew more than
// linearMaxGrowth times from 40 KB (7.5 times the size: a linear scan measures
// 5 to 15 here, at load averages up to 39 on 32 cores; a quadratic one about
// 56). The best of a few calls is compared, so a scheduler stall does not fail
// the test. CAVIAR_LINEAR_REPORT=1 prints the growth table for every case and
// profile; CAVIAR_LINEAR_SKIP names cases to leave out (to measure a known-slow
// engine).

const (
	linearBoundMs       = 2000.0
	linearMaxGrowth     = 30.0
	linearGrowthFloorMs = 100.0
)

type linearCase struct {
	name string
	unit string // repeated to the size
}

// linearCases covers every row of the table and every locator of the apply
// passes: for each, a run of its candidate prefix glued by a separator the
// row's class accepts (so the run is one token) and a near miss (the prefix
// followed by too short a body, or by a body that fails the row's end test).
var linearCases = []linearCase{
	// row 1a github-stateless-token (perf-73) and its near misses
	{"ghs-starts", "-ghs_AAAAAAAA"},
	{"ghs-starts-long", "-ghs_" + strings.Repeat("A", 24)},
	{"ghs-one-dot", "-ghs_" + strings.Repeat("A", 24) + ".B"},
	{"ghs-dot-chain-short", "-ghs_AAAAAAAAAAAAAAAAAAAAAAAA.B-ghs_AAAA"},
	{"ghs-dots-only", "-ghs_" + strings.Repeat("A", 20) + "..."},
	{"ghs-underscore", "_ghs_AAAAAAAA"},
	{"ghs-space", " ghs_AAAAAAAAAAAAAAAAAAAAAAAA.B"},
	// row 1b gitlab-job-token, its instance prefix and near misses
	{"glcbt-starts", "-glcbt-AAAAAAAA"},
	{"glcbt-instance", "a-glcbt-AAAAAAAAAAAAAAAAAAA"},
	{"glcbt-instance-long", strings.Repeat("a", 31) + "-glcbt-AAAA"},
	{"glcbt-prefix-dashes", "a-a-a-a-a-a-a-a-a-a-a-a-a-a-a-a-a-glcbt-"},
	{"glcbt-dots", "-glcbt-" + strings.Repeat("A", 20) + ".."},
	// row 2 jwt
	{"jwt-starts", "-eyJAAAAAAAA"},
	{"jwt-one-dot", "-eyJAAAAAAAAAAAA.BBBBBBBBBBBB"},
	{"jwt-two-dots-short", "-eyJAAAAAAAAAAAA.BBBBBBBBBBBB.CCC"},
	{"jwt-dashes", "eyJAAAAAAAAAAAA.BBBBBBBBBBBB.CCCCC-"},
	// rows 3–17 shapes
	{"aws", "-AKIAAAAAAAAAAAAAAA"},
	{"aws-glued", "AKIA"},
	{"openai", "-sk-AAAAAAAA"},
	{"openai-dash-tail", "-sk-" + strings.Repeat("-", 30)},
	{"github-token", "-ghp_AAAAAAAAAA"},
	{"github-token-underscore", "-ghp_" + strings.Repeat("A", 35) + "_"},
	{"github-pat", "-github_pat_AAAAA"},
	{"gitlab-pat", "-glpat-AAAAAAAA"},
	{"letterbox", "-lbx1_AAAAAAAA"},
	{"slack", "-xoxb-AAAA"},
	{"slack-dash-tail", "-xoxb-" + strings.Repeat("-", 20)},
	{"google", "-AIzaAAAAAAAA"},
	{"stripe", "-sk_live_AAAA"},
	{"huggingface", "-hf_AAAAAAAA"},
	{"npm", "-npm_AAAAAAAA"},
	{"pypi", "-pypi-AAAAAAAA"},
	{"tailscale", "-tskey-AAAAAAAA"},
	{"age", " AGE-SECRET-KEY-1AAAA"},
	{"grafana", "-glsa_" + strings.Repeat("A", 32) + "_0123456"},
	{"cloudflare", "-cfk_AAAAAAAA"},
	{"cloudflare-all", "-cfast_AA-cfut_AA-cfat_AA-cfk_AA"},
	{"gemini", "-AQ.AAAAAAAA"},
	{"antiphon", "-antiphon_cap_AAAA"},
	// rows 18–28
	{"signed-url-amp", "&amp;"},
	{"signed-url-entity", "&#0000000000000000000"},
	{"signed-url-hex", "&#x000000000000"},
	{"signed-url-names", "?sig&code&auth&key&pwd"},
	{"signed-url-eq", "?sig=&"},
	{"bearer-header", "authorization: "},
	{"bearer-header-ws", "authorization:" + strings.Repeat(" ", 40)},
	{"bearer-header-bearer", "authorization: bearer "},
	{"header-names", "x-api-key:"},
	{"header-names-ws", "authorization" + strings.Repeat(" ", 40)},
	{"header-basic", "authorization: basic "},
	{"json-key-quote", `"secret`},
	{"json-key-colon", `"password":`},
	{"json-key-escape", `\\\\\\\\"token":`},
	{"json-key-ident", `"` + strings.Repeat("a", 40) + `token`},
	{"json-schema", `"secret":{"default":`},
	{"json-schema-open", `{"token":{`},
	{"url-scheme", "://"},
	{"url-user", "a://b:"},
	{"url-userinfo", "a://bbbbbbbbbbbbbbbb:cccccccccc"},
	{"url-template", "a://u:PASSWORD@"},
	{"url-backslash", `a:\/\/b:`},
	{"cli-flag", "--password "},
	{"cli-flag-glued", "--a-b-c-d-e-f-g-h-password"},
	{"cli-flag-eq", "-password="},
	{"mysql-word", "mysql "},
	{"mysql-dash", "mysql -"},
	{"mysql-quotes", `mysql "'`},
	{"env-family", "API_KEY"},
	{"env-family-eq", "SECRET="},
	{"env-ident", strings.Repeat("A", 40) + "_TOKEN"},
	{"env-path", "X_DIR=/a/"},
	{"env-path-segment", "X_DIR=/" + strings.Repeat("a", 31) + "/"},
	{"env-export", "export "},
	{"bare-bearer", "bearer "},
	{"bare-token", "token "},
	{"bare-bearer-tabs", "bearer" + strings.Repeat("\t", 30)},
	{"pem-begin", "-----BEGIN "},
	{"pem-header", "-----BEGIN AAAA PRIVATE KEY-----\n"},
	// links that stay readable
	{"link-short", "https://a.io/?X-Amz-Credential=AKIAAAAAAAAAAAAAAAAA&X-Amz-Expires=60&X-Amz-Signature=abcdef0123456789 "},
	{"link-chain", "https://a.io/?X-Amz-Expires=60&X-Amz-Signature=abcdef0123456789&u="},
	{"link-starts", "https://"},
	{"link-lifetimes", "&X-Amz-Expires=60"},
	{"link-signatures", "&X-Goog-Signature=abcdef0123456789"},
	// glued runs: one needle after another with no separator
	{"glued-ghs", "ghs_"},
	{"glued-glcbt", "glcbt-"},
	{"glued-eyj", "eyJ"},
	{"glued-env", "TOKEN"},
	{"glued-env-dots", "A.TOKEN"},
	{"glued-json", `"` + strings.Repeat("secret", 1000)},
	{"glued-cli", "password"},
	{"glued-cli-dash", "-password"},
	{"glued-header", "authorization"},
	{"glued-bearer", "bearer"},
	{"glued-token", "token"},
	{"glued-mysql", "mysql"},
	{"glued-question", "?"},
	{"glued-amp", "&"},
	{"glued-hash", "#"},
	{"glued-backslash", `\`},
	{"glued-colon", ":"},
	{"glued-colon-slash", ":/"},
	{"glued-sig-value", "?sig="},
	{"glued-at", "a://b:c@"},
	{"marker", "[REDACTED:jwt:"},
	{"backslash-quote", `\"`},
}

func linearInput(unit string, size int) string {
	return strings.Repeat(unit, size/len(unit)+1)[:size]
}

// bestMs is the fastest of n calls after a warm-up.
func bestMs(n int, fn func()) float64 {
	fn()
	best := -1.0
	for i := 0; i < n; i++ {
		start := time.Now()
		fn()
		ms := float64(time.Since(start).Microseconds()) / 1000
		if best < 0 || ms < best {
			best = ms
		}
	}
	return best
}

func linearProfiles(t *testing.T) map[string]*Redactor {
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

func TestLinearAdversarialRuns(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	report := os.Getenv("CAVIAR_LINEAR_REPORT") != ""
	profiles := linearProfiles(t)
	names := []string{"full-1", "fast-1"}
	skip := os.Getenv("CAVIAR_LINEAR_SKIP") // comma-separated case names
	check := func(c linearCase, p string) string {
		r := profiles[p]
		small, large := linearInput(c.unit, 40_000), linearInput(c.unit, 300_000)
		msSmall := bestMs(3, func() { _, _, _ = r.String(small) })
		msLarge := bestMs(3, func() { _, _, _ = r.String(large) })
		growth := msLarge / max(msSmall, 0.05)
		if report {
			ms10 := bestMs(3, func() { _, _, _ = r.String(linearInput(c.unit, 10_000)) })
			fmt.Printf("%-26s %-6s 10k %8.2f  40k %8.2f  300k %9.2f ms  growth40-300 %5.1f\n", c.name, p, ms10, msSmall, msLarge, growth)
		}
		if msLarge > linearBoundMs {
			return fmt.Sprintf("%s %s: 300 KB in %.0f ms (bound %.0f)", c.name, p, msLarge, linearBoundMs)
		}
		if msLarge > linearGrowthFloorMs && growth > linearMaxGrowth {
			return fmt.Sprintf("%s %s: 40 KB %.1f ms -> 300 KB %.1f ms (growth %.1f > %.0f)", c.name, p, msSmall, msLarge, growth, linearMaxGrowth)
		}
		return ""
	}
	// A few cases at a time. A busy machine can slow one measure: a case that is
	// over is measured again alone, and a quadratic one is over every time.
	type job struct {
		c linearCase
		p string
	}
	jobs := make(chan job)
	var over []job
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range min(4, runtime.GOMAXPROCS(0)) {
		wg.Go(func() {
			for j := range jobs {
				if check(j.c, j.p) != "" {
					mu.Lock()
					over = append(over, j)
					mu.Unlock()
				}
			}
		})
	}
	for _, c := range linearCases {
		if skip != "" && strings.Contains(","+skip+",", ","+c.name+",") {
			continue
		}
		for _, p := range names {
			jobs <- job{c, p}
		}
	}
	close(jobs)
	wg.Wait()
	for _, j := range over {
		message := check(j.c, j.p)
		for range 2 {
			if message != "" {
				message = check(j.c, j.p)
			}
		}
		if message != "" {
			t.Error(message)
		}
	}
}

// TestLinearRowAttribution prints, for every case, the costliest row on the
// 40 KB run (the row alone on the raw input). Enabled by CAVIAR_LINEAR_REPORT=2.
func TestLinearRowAttribution(t *testing.T) {
	if os.Getenv("CAVIAR_LINEAR_REPORT") != "2" {
		t.Skip("set CAVIAR_LINEAR_REPORT=2")
	}
	r := keyed()
	for _, c := range linearCases {
		in := linearInput(c.unit, 40_000)
		type cell struct {
			rule string
			ms   float64
		}
		var cells []cell
		for i := range r.table {
			ru := &r.table[i]
			ms := bestMs(1, func() {
				counts := map[string]int{}
				d := newDocument(allNeedles(), in)
				defer d.release()
				if ru.apply != nil {
					_, _ = ru.apply(d, counts)
				} else {
					_ = r.applyRegex(ru, d, counts)
				}
			})
			cells = append(cells, cell{ru.id, ms})
		}
		sort.Slice(cells, func(i, j int) bool { return cells[i].ms > cells[j].ms })
		fmt.Printf("%-26s %-24s %8.2f ms  %-24s %8.2f ms\n", c.name, cells[0].rule, cells[0].ms, cells[1].rule, cells[1].ms)
	}
}

// TestGithubStatelessRunSkipIsExact compares the github-stateless-token scan
// (a failed start skips its base64url run) with the same row scanned from
// every candidate, on random texts built from the row's own pieces: the two
// find the same matches.
func TestGithubStatelessRunSkipIsExact(t *testing.T) {
	plainScan := newCandidateScan(candidateSpec{body: `ghs_[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]+){2,}`, needles: []string{"ghs_"}, wordStart: true})
	pieces := []string{"ghs_", "-ghs_", "A", "AAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAA", "b9", ".", "..", ".AB", ".C-D", "-", "_", " ", "é", "x.y", "\n"}
	x := uint32(0x5eed)
	for i := 0; i < 20000; i++ {
		var b strings.Builder
		n := 1 + i%40
		for j := 0; j < n; j++ {
			x = x*1664525 + 1013904223
			b.WriteString(pieces[int(x>>16)%len(pieces)])
		}
		s := b.String()
		got, want := scanGithubStatelessToken.findAll(newDocument(allNeedles(), s)), plainScan.findAll(newDocument(allNeedles(), s))
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("case %d: run skip %v, every start %v", i, got, want)
		}
	}
}
