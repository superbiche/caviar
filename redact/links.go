// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

// Signed links that stop working within the hour stay readable, for every row.
//
// A tool prints such a link to be opened now, and a link without its signature
// opens nothing. What stays readable gives no access on its own: the id of the
// key, the token of a session without its secret key, and a signature for this
// link only. The engine does not know the time, so the link must state how long
// it lives. A link that states a date (`se=`, `Expires=`) stays masked, and so
// does one without a signature: it opens nothing, and what it holds can be any
// credential.

import (
	"regexp"
	"slices"
	"sort"
	"strings"
)

var (
	linkStart = regexp.MustCompile(`https?:(?://|\\/\\/)`)
	linkText  = regexp.MustCompile(`https?:(?://|\\/\\/)(?:[^` + wsChars + "\"'`" + `<>\\]|\\/|\\u0026)*`)
	linkSep   = regexp.MustCompile(`&(?:amp;|#0*38;|#x0*26;)?|\\u0026`)
	lifetimes = regexp.MustCompile(`(?i)x-(?:amz|goog)-expires`)
	hourValue = regexp.MustCompile(`^(?:[1-9][0-9]{0,2}|[12][0-9]{3}|3[0-5][0-9]{2}|3600)[).,;\]}*|]*$`)
	linkValue = regexp.MustCompile(`^(?:[A-Za-z0-9%+=_.~:@/-]|\\/)+[).,;\]}*|]*$`)
	signature = regexp.MustCompile(`^[0-9A-Fa-f]{64,}[).,;\]}*|]*$`) // HMAC-SHA256 is the shortest one
)

// linkParams are the parameters that sign a link, by the one that says how long
// it lives. The first one is the signature.
var linkParams = map[string][]string{
	"X-Amz-Expires":  {"X-Amz-Signature", "X-Amz-Credential", "X-Amz-Security-Token"},
	"X-Goog-Expires": {"X-Goog-Signature", "X-Goog-Credential"},
}

// readable are ranges of a text that no row redacts, in ascending order.
type readable [][2]int

// shortLinks lists the values that sign the short-lived links of s.
func shortLinks(s string) readable {
	if !strings.Contains(s, "-Expires=") {
		return nil
	}
	var kept readable
	for _, m := range linkText.FindAllStringIndex(s, -1) {
		for a, b := m[0], m[1]; a < b; {
			end := b
			if next := linkStart.FindStringIndex(s[a+1 : b]); next != nil { // an address in an address
				end = a + 1 + next[0]
			}
			kept = appendShortLink(kept, s, a, end)
			a = end
		}
	}
	return kept
}

func appendShortLink(kept readable, s string, a, b int) readable {
	q := strings.IndexByte(s[a:b], '?')
	if q < 0 || len(lifetimes.FindAllStringIndex(s[a:b], 2)) != 1 {
		return kept
	}
	var signs []string          // the parameters that sign this link
	signed := map[string]bool{} // the parameters whose value has the form of a signature
	for pass := range 2 {
		for i := a + q + 1; i < b; {
			end, next := b, b
			if m := linkSep.FindStringIndex(s[i:b]); m != nil {
				end, next = i+m[0], i+m[1]
			}
			name, value, _ := strings.Cut(s[i:end], "=")
			if pass == 0 {
				if params, ok := linkParams[name]; ok && hourValue.MatchString(value) {
					signs = params
				}
				if (name == "X-Amz-Signature" || name == "X-Goog-Signature") && signature.MatchString(value) {
					signed[name] = true
				}
			} else if slices.Contains(signs, name) && (name == signs[0] && signature.MatchString(value) || name != signs[0] && linkValue.MatchString(value)) {
				kept = append(kept, [2]int{end - len(value), next}) // a named value runs into `&amp;`
			}
			i = next
		}
		if signs == nil || !signed[signs[0]] {
			break
		}
	}
	return kept
}

// holds reports that s[a:b] lies in one of the ranges.
func (k readable) holds(a, b int) bool {
	i := sort.Search(len(k), func(i int) bool { return k[i][1] >= b })
	return i < len(k) && k[i][0] <= a
}
