// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

import (
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// exotic writes a needle with the letters `(?i)` folds from outside ASCII.
var exotic = strings.NewReplacer("k", "\u212a", "s", "\u017f", "i", "\u0131", "I", "\u0130")

// allNeedles is the table of every declared row, whatever its profile.
func allNeedles() *needleTable {
	allNeedlesMu.Lock()
	defer allNeedlesMu.Unlock()
	if allNeedlesTable == nil || allNeedlesOf != len(needleSets) {
		groups := make([]needleGroup, len(needleSets))
		for g := range groups {
			groups[g] = g
		}
		allNeedlesTable, allNeedlesOf = newNeedleTable(groups), len(needleSets)
	}
	return allNeedlesTable
}

var (
	allNeedlesMu    sync.Mutex
	allNeedlesTable *needleTable
	allNeedlesOf    int
)

// needlePieces are the literals of every row, whole, cut and re-cased, with
// the separators the rows tell apart: a random text over them is dense in
// candidates and near misses.
func needlePieces() []string {
	pieces := []string{" ", " ", "\n", "\t", "=", "=", ":", ": ", "\"", "\"", "'", `\`, `\"`, "{", "}", ",", "-", "--", "_", ".", "/", "//", "@", "?", "&", "#", ";", "`",
		"a", "Z", "0", "é", "x9", "Ab3xyz9Q", "abcdefgh12345678", strings.Repeat("aB3", 14), "-p", "KEY", "export ", "set ", "reset ", "const\t", "bearer ", "basic ",
		"user:", "https", "$(", "(", ")", "[REDACTED:jwt:0a1b2c3d]", "[REDACTED:"}
	for _, n := range allNeedles().needles {
		pieces = append(pieces, n.lit, strings.ToUpper(n.lit), n.lit[:len(n.lit)-1], n.lit[1:])
		if e := exotic.Replace(n.lit); e != n.lit {
			pieces = append(pieces, e)
		}
	}
	return pieces
}

// TestNeedleIndexListsEveryOccurrence compares each group's list with a search
// of each of its needles by its folded regex.
func TestNeedleIndexListsEveryOccurrence(t *testing.T) {
	rng, pieces := newTestRand(7), needlePieces()
	var ix needleIndex
	finders := map[string]*regexp.Regexp{}
	for i := 0; i < 1500; i++ {
		s := rng.text(pieces, i%50)
		ix.build(allNeedles(), s)
		for g := 0; g < len(needleSets); g++ {
			want := [][2]int{}
			for _, n := range allNeedles().needles {
				member := false
				for _, ng := range n.groups {
					member = member || ng == g
				}
				if !member {
					continue
				}
				p := regexp.QuoteMeta(n.lit)
				if n.ci {
					p = pyFoldI(`(?i)` + p)
				}
				re, ok := finders[p]
				if !ok {
					re = regexp.MustCompile(p)
					finders[p] = re
				}
				for at := 0; at <= len(s); {
					m := re.FindStringIndex(s[at:])
					if m == nil {
						break
					}
					want = append(want, [2]int{at + m[0], at + m[1]})
					at += m[0] + 1
				}
			}
			sort.Slice(want, func(a, b int) bool {
				if want[a][0] != want[b][0] {
					return want[a][0] < want[b][0]
				}
				return want[a][1] > want[b][1]
			})
			want = slices.Compact(want) // `clé` and `clÉ` are one text for the folded regex
			got := [][2]int{}
			for k := ix.first[g]; k != noOccurrence; k = ix.occ[k].next {
				got = append(got, [2]int{int(ix.occ[k].start), int(ix.occ[k].end)})
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("group %d of %q: index %v, search %v", g, s, got, want)
			}
		}
	}
}

// TestIndexedRowsMatchTheRegexPath compares the whole engine over the index
// with the engine that searches every needle and prefix by regex, on dense
// random texts, for every profile.
func TestIndexedRowsMatchTheRegexPath(t *testing.T) {
	rng, pieces := newTestRand(0xca6), needlePieces()
	fast, err := NewProfile([]byte("0123456789abcdef"), "fast-1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { forceRegexPath = false }()
	for i := 0; i < 12000; i++ {
		s := rng.text(pieces, 1+i%40)
		for _, r := range []*Redactor{keyed(), fast} {
			forceRegexPath = false
			got, gotHits, gotErr := r.String(s)
			forceRegexPath = true
			want, wantHits, wantErr := r.String(s)
			if got != want || !reflect.DeepEqual(gotHits, wantHits) || (gotErr == nil) != (wantErr == nil) {
				t.Fatalf("case %d %q:\nindex %q %v %v\nregex %q %v %v", i, s, got, gotHits, gotErr, want, wantHits, wantErr)
			}
		}
	}
}

// TestPrefixSearchIsTheRegexSearch: a prefix row reads its match from the
// identifier run around a needle; from every position of dense random texts it
// is the leftmost match of the row's own regex. The assignment search never
// resumes inside a run (a value or a delimiter ends there), where findFrom
// would take the resume point for a line start.
func TestPrefixSearchIsTheRegexSearch(t *testing.T) {
	rng := newTestRand(0x5ea)
	pieces := []string{" ", " ", "\t", "\n", "\u00a0", "=", "=", ":", ": ", "\"", "\"", `\`, `\"`, "{", "-", "_", ".", ",", "é", "K9", "api", "key", "x",
		"\u212a", "\u0131", "to\u212aen", "\u017fecret=", `"\u017fecret":`, "con\u017ft ", "ap\u0130_key", "\u017fet\t"}
	for _, w := range assignKeywords {
		pieces = append(pieces, w, w+" ")
	}
	for _, w := range []string{"token", "TOKEN", "secret", "API_KEY", "credentials", "auth", "api-key"} {
		pieces = append(pieces, w, w, `"`+w+`"`, `"my_`+w+`": {`, w+"=", "."+w+" = ")
	}
	pieces = append(pieces, `"token`+strings.Repeat(`\`, 63)+`":`, `"token`+strings.Repeat(`\`, 64)+`":`)
	rows := map[string]*prefixScan{"assignment": scanAssignPrefix, "json field": scanJSONLocate, "json object": scanJSONSchemaObj}
	found := map[string]int{}
	for i := 0; i < 6000; i++ {
		s := rng.text(pieces, 1+i%12)
		d := newDocument(allNeedles(), s)
		for name, row := range rows {
			for pos := 0; pos <= len(s); pos++ {
				if row == scanAssignPrefix && pos > 0 && pos < len(s) && insideRun(s, pos) {
					continue
				}
				start, end, ok := row.scanner(d).search(pos)
				want := findFrom(row.re(), s, pos)
				if ok != (want != nil) || ok && (start != want[0] || end != want[1]) {
					t.Fatalf("%s row from %d of %q: [%d %d] %v, regex %v", name, pos, s, start, end, ok, want)
				}
				if ok {
					found[name]++
				}
			}
		}
		d.release()
	}
	for name := range rows {
		if found[name] < 1000 {
			t.Errorf("%s row: only %d matches compared", name, found[name])
		}
	}
}

// TestEveryRowCompiles: the rows' regexes compile on first use, so a pattern
// that does not compile would only fail on a text with a candidate.
func TestEveryRowCompiles(t *testing.T) {
	for _, ru := range New(nil).table {
		switch l := ru.locator().(type) {
		case *candidateScan:
			l.anchored()
			l.needleRes()
		case *prefixScan:
			l.re()
			l.needleRes()
		default:
			t.Errorf("%s: unknown locator %T", ru.id, l)
		}
	}
	cliNames.anchored()
}

// TestExoticLetterKeepsTheIndex: one letter that `(?i)` folds from outside
// ASCII must not send the whole text to the regex locators, some fifty times
// slower.
func TestExoticLetterKeepsTheIndex(t *testing.T) {
	plain := strings.Repeat("2026-12-23 09:14:07 INFO worker accepted job 4821 from queue mail é\n", 4000)
	r := keyed()
	cost := func(s string) time.Duration {
		best := time.Hour
		for i := 0; i < 5; i++ {
			start := time.Now()
			if _, _, err := r.String(s); err != nil {
				t.Fatal(err)
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	if a, b := cost(plain), cost(plain+"\u0131"); b > 10*a {
		t.Fatalf("%v with one dotless i, %v without", b, a)
	}
}

func insideRun(s string, pos int) bool {
	before, _ := utf8.DecodeLastRuneInString(s[:pos])
	after, _ := utf8.DecodeRuneInString(s[pos:])
	return !utf8.RuneStart(s[pos]) || assignRunRune(before) && assignRunRune(after)
}

// TestEscapedURLIsLocated: a URL inside a JSON string may escape its slashes.
func TestEscapedURLIsLocated(t *testing.T) {
	for _, sep := range []string{"://", `:\/\/`, `:/\/`, `:\//`} {
		in := "postgres" + sep + "app:FAKEurlpassword@db.internal/x"
		out, hits, err := keyed().String(in)
		if err != nil || strings.Contains(out, "FAKEurlpassword") || len(hits) != 1 || hits[0].Rule != "url-credentials" {
			t.Errorf("%q: %q %v %v", in, out, hits, err)
		}
	}
}

// TestDocumentsAreNotShared: concurrent calls on one Redactor, whose
// documents come from one pool, answer as a lone call does.
func TestDocumentsAreNotShared(t *testing.T) {
	r, rng, pieces := keyed(), newTestRand(3), needlePieces()
	inputs, want := make([]string, 200), make([]string, 200)
	for i := range inputs {
		inputs[i] = rng.text(pieces, 1+i)
		want[i], _, _ = r.String(inputs[i])
	}
	var wg sync.WaitGroup
	errs := make(chan string, 8)
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range inputs {
				k := (i*7 + w*31) % len(inputs)
				if got, _, _ := r.String(inputs[k]); got != want[k] {
					errs <- fmt.Sprintf("input %d: %q, alone %q", k, got, want[k])
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

func TestPairIndex(t *testing.T) {
	table := newNeedleTable([]needleGroup{scanNames.group})
	var index needleIndex
	for next := -1; next < 256; next++ {
		input := "Pw"
		if next >= 0 {
			input += string([]byte{byte(next)})
		}
		index.build(table, input)
		// D and d also complete the longer "pwd" anchor.
		pairs := 0
		for _, occ := range index.occ {
			if occ.start == 0 && occ.end == 2 {
				pairs++
			}
		}
		if pairs != 1 {
			t.Fatalf("wrong pair span or multiplicity with following byte %d", next)
		}
	}
}
