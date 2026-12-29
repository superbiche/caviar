// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package redact

// The needle index: one pass over a text finds the literals every row looks
// for.
//
// A row of the table can only match around one of its literal needles
// (locate.go). Searching each needle of each row on its own reads the text
// some sixty times, and nearly always finds nothing. The index reads it once:
// a rolling window of three bytes, folded to lowercase, is hashed into a small
// table; a filled entry names the needles that can start (or be anchored)
// there, and only those are compared. Each row then walks the list of its own
// occurrences, and a row that has none is not run at all.
//
// The index proposes positions and decides nothing: the row's regex and
// procedures judge every candidate as before. It is linear: each position
// compares at most the needles that share its three bytes, each bounded by its
// own length, and each occurrence is listed once per row.

import (
	"math"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	needleWindow = 3
	needleBits   = 13
	needleMul    = 0x9E3779B1 // 2^32 / golden ratio (Fibonacci hashing)
	foldWindow   = 0x202020   // sets the ASCII lowercase bit of the three bytes
)

// needleGroup names the needle set of one row: it indexes needleSets and the
// per-row occurrence lists.
type needleGroup = int

type needleSet struct {
	lits []string // lowercase when ci
	ci   bool
}

// needleSets are the needles of every row, declared at package initialisation.
var needleSets []needleSet

// addNeedles declares the needle set of one row. The needles of a set share
// one anchor offset, so that its occurrences are listed in ascending order. The
// index folds ASCII letters only: a needle with another letter lists both cases.
func addNeedles(lits []string, ci bool) needleGroup {
	for _, lit := range lits {
		if len(lit) < needleWindow-1 || len(lit) > math.MaxUint8 || (ci && lit != asciiLower(lit)) {
			panic("redact: unusable needle " + lit)
		}
		if needleAnchor(lit) != needleAnchor(lits[0]) {
			panic("redact: needles of one row need one anchor offset")
		}
	}
	needleSets = append(needleSets, needleSet{lits, ci})
	return len(needleSets) - 1
}

// needleAnchor skips a leading run of dashes, which ordinary text is full of.
func needleAnchor(lit string) int {
	a := 0
	for lit[a] == '-' && a+needleWindow < len(lit) {
		a++
	}
	return a
}

// needle is one literal and the rows that look for it.
type needle struct {
	lit    string
	ci     bool
	anchor int // offset of the three bytes that locate it
	groups []needleGroup
}

// needleTable is the matcher of a list of rows: a profile looks for the
// needles of its own rows only.
type needleTable struct {
	needles []needle
	pairs   bool                    // at least one two-byte needle needs a final partial window
	slots   [1 << needleBits]uint16 // window hash -> 1 + bucket, 0 when no needle is anchored there
	buckets [][]int                 // needles by bucket, longest first
}

func newNeedleTable(groups []needleGroup) *needleTable {
	t := &needleTable{}
	for _, g := range groups {
		for _, lit := range needleSets[g].lits {
			t.add(lit, needleSets[g].ci, g)
		}
	}
	return t
}

func needleSlot(window uint32) uint32 {
	return (window | foldWindow) * needleMul >> (32 - needleBits)
}

func window(s string) uint32 { return uint32(s[0]) | uint32(s[1])<<8 | uint32(s[2])<<16 }

func (t *needleTable) add(lit string, ci bool, g needleGroup) {
	for i := range t.needles {
		if n := &t.needles[i]; n.lit == lit && n.ci == ci {
			n.groups = append(n.groups, g)
			return
		}
	}
	id := len(t.needles)
	t.needles = append(t.needles, needle{lit: lit, ci: ci, anchor: needleAnchor(lit), groups: []needleGroup{g}})
	// Index a pair under every possible folded third byte. Only table
	// construction pays for expansion. Collection checks the literal itself,
	// and each bucket must contain the pair just once even on a hash collision.
	if len(lit) == needleWindow-1 {
		t.pairs = true
		seen := make(map[uint32]bool)
		for c := range 256 {
			slot := needleSlot(uint32(lit[0]) | uint32(lit[1])<<8 | uint32(c)<<16)
			if !seen[slot] {
				t.insert(slot, id)
				seen[slot] = true
			}
		}
		return
	}
	t.insert(needleSlot(window(lit[needleAnchor(lit):])), id)
}

func (t *needleTable) insert(slot uint32, id int) {
	b := t.slots[slot]
	if b == 0 {
		t.buckets = append(t.buckets, nil)
		if len(t.buckets) > math.MaxUint16 {
			panic("redact: too many needle buckets")
		}
		b = uint16(len(t.buckets))
		t.slots[slot] = b
	}
	bucket := append(t.buckets[b-1], id)
	for i := len(bucket) - 1; i > 0 && len(t.needles[bucket[i]].lit) > len(t.needles[bucket[i-1]].lit); i-- {
		bucket[i], bucket[i-1] = bucket[i-1], bucket[i]
	}
	t.buckets[b-1] = bucket
}

// occurrence is one needle found in a text; next chains the occurrences of
// one group.
type occurrence struct {
	start, end int32
	next       int32
}

const noOccurrence = int32(-1)

// needleIndex lists the occurrences of every group in one text, by position,
// the longest needle first when two start together.
type needleIndex struct {
	first, last []int32
	occ         []occurrence
}

func (ix *needleIndex) reset() {
	if len(ix.first) != len(needleSets) {
		ix.first, ix.last = make([]int32, len(needleSets)), make([]int32, len(needleSets))
	}
	for i := range ix.first {
		ix.first[i], ix.last[i] = noOccurrence, noOccurrence
	}
	ix.occ = ix.occ[:0]
}

// indexable reports whether positions of s fit the index.
func indexable(s string) bool { return len(s) < math.MaxInt32 }

// build indexes s for the needles of t.
//
// The `(?i)` patterns also fold four letters outside ASCII into their needles
// (hasExoticFold). A text that holds one is read through a copy where each
// stands as its ASCII letter, and the positions are mapped back.
func (ix *needleIndex) build(t *needleTable, s string) {
	ix.reset()
	if ix.scan(t, s, s, nil) && hasExoticFold(s) {
		ix.reset()
		folded, shifts := foldExotic(s)
		ix.scan(t, folded, s, shifts)
	}
}

// scan lists the needles of read, the text s or its folded copy, and reports
// whether read holds a byte outside ASCII.
func (ix *needleIndex) scan(t *needleTable, read, s string, shifts []foldShift) bool {
	if len(read) < needleWindow-1 {
		return !isASCII(read)
	}
	w := uint32(read[0])<<8 | uint32(read[1])<<16
	seen := read[0] | read[1]
	for i := needleWindow - 1; i < len(read); i++ {
		c := read[i]
		seen |= c
		w = w>>8 | uint32(c)<<16
		if b := t.slots[(w|foldWindow)*needleMul>>(32-needleBits)]; b != 0 {
			ix.collect(t, read, i-(needleWindow-1), t.buckets[b-1], s, shifts)
		}
	}
	// Pad the last pair for lookup only. collect rejects longer needles
	// because their end would be outside read.
	if t.pairs {
		if b := t.slots[needleSlot(w>>8)]; b != 0 {
			ix.collect(t, read, len(read)-2, t.buckets[b-1], s, shifts)
		}
	}
	return seen >= 0x80
}

// collect lists the needles of one bucket that are anchored at position at.
func (ix *needleIndex) collect(t *needleTable, read string, at int, bucket []int, s string, shifts []foldShift) {
	for _, id := range bucket {
		n := &t.needles[id]
		start := at - n.anchor
		end := start + len(n.lit)
		if start < 0 || end > len(read) {
			continue
		}
		if n.ci {
			if !equalFoldLower(read[start:end], n.lit) {
				continue
			}
		} else if read[start:end] != n.lit {
			continue
		}
		if shifts != nil {
			start, end = unfold(shifts, start), unfold(shifts, end)
			if !n.ci && s[start:end] != n.lit { // only (?i) rows fold
				continue
			}
		}
		for _, g := range n.groups {
			k := int32(len(ix.occ))
			ix.occ = append(ix.occ, occurrence{int32(start), int32(end), noOccurrence})
			if ix.last[g] == noOccurrence {
				ix.first[g] = k
			} else {
				ix.occ[ix.last[g]].next = k
			}
			ix.last[g] = k
		}
	}
}

// foldShift says that positions of a folded copy after at lie by bytes
// further in the text.
type foldShift struct{ at, by int }

// foldExotic replaces each letter of hasExoticFold by its ASCII letter.
func foldExotic(s string) (string, []foldShift) {
	var b strings.Builder
	b.Grow(len(s))
	var shifts []foldShift
	last, by := 0, 0
	for i, r := range s {
		var to byte
		switch r {
		case '\u212a':
			to = 'k'
		case '\u017f':
			to = 's'
		case '\u0131', '\u0130':
			to = 'i'
		default:
			continue
		}
		b.WriteString(s[last:i])
		by += utf8.RuneLen(r) - 1
		shifts = append(shifts, foldShift{b.Len(), by})
		b.WriteByte(to)
		last = i + utf8.RuneLen(r)
	}
	b.WriteString(s[last:])
	return b.String(), shifts
}

// unfold maps a position of a folded copy back to its text.
func unfold(shifts []foldShift, pos int) int {
	i := sort.Search(len(shifts), func(i int) bool { return shifts[i].at >= pos })
	if i == 0 {
		return pos
	}
	return pos + shifts[i-1].by
}

// equalFoldLower reports that s is the lowercase literal under ASCII case
// folding.
func equalFoldLower(s, lower string) bool {
	if len(s) != len(lower) {
		return false
	}
	for i := 0; i < len(lower); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// ------------------------------------------------------------------ one text under redaction

// document is the text a row works on, with the facts that depend only on that
// text: the needle index, the marker spans already present (P0), the line
// index (P1) and the links that stay readable. They are shared by the rows and rebuilt when a row changed the
// text.
type document struct {
	s      string
	table  *needleTable
	index  needleIndex
	regex  bool // no index: locate with one regex per needle (locate.go)
	marks  *owned
	breaks *lineEnds
	links  readable
	linked bool // links is known
}

var documents = sync.Pool{New: func() any { return new(document) }}

// newDocument is the document of s for the rows whose needles t holds.
func newDocument(t *needleTable, s string) *document {
	d := documents.Get().(*document)
	d.table = t
	d.set(s)
	return d
}

// maxPooledOccurrences bounds the memory an idle document keeps.
const maxPooledOccurrences = 1 << 14

// release returns d to the pool without the text or anything that names it.
func (d *document) release() {
	d.s, d.marks, d.breaks, d.links, d.linked = "", nil, nil, nil, false
	if cap(d.index.occ) > maxPooledOccurrences {
		d.index.occ = nil
	}
	documents.Put(d)
}

func (d *document) set(s string) {
	d.s, d.marks, d.breaks, d.links, d.linked = s, nil, nil, nil, false
	if d.regex = forceRegexPath || !indexable(s); !d.regex {
		d.index.build(d.table, s)
	}
}

// lacks reports that no needle of the group occurs in the text, so its row
// cannot match.
func (d *document) lacks(g needleGroup) bool { return !d.regex && d.index.first[g] == noOccurrence }

// markerNeedles locates the markers a text already carries (P0).
var markerNeedles = addNeedles([]string{"[REDACTED:"}, false)

func (d *document) owned() *owned {
	if d.marks == nil {
		if d.lacks(markerNeedles) {
			d.marks = noOwned
		} else {
			d.marks = newOwned(d.s)
		}
	}
	return d.marks
}

func (d *document) lineEnds() *lineEnds {
	if d.breaks == nil {
		d.breaks = newLineEnds(d.s)
	}
	return d.breaks
}

func (d *document) shortLinks() readable {
	if !d.linked {
		d.links, d.linked = shortLinks(d.s), true
	}
	return d.links
}

// hasExoticFold reports whether s contains a letter the `(?i)` patterns fold
// into the needles' ASCII alphabet (K→k, ſ→s natively; ı/İ→i through
// pyFoldI).
func hasExoticFold(s string) bool {
	return strings.Contains(s, "\u212a") || strings.Contains(s, "\u017f") ||
		strings.Contains(s, "\u0131") || strings.Contains(s, "\u0130")
}
