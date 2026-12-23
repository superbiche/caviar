// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

package library

import (
	"strings"
	"testing"

	"github.com/superbiche/caviar/redact"
)

const secret = "TOKEN=a1b2c3d4e5"

func opened(t *testing.T) uint64 {
	t.Helper()
	handle := Open([]byte(strings.Repeat("k", 32)), "full-1")
	if handle == 0 {
		t.Fatal("no handle")
	}
	t.Cleanup(func() { Close(handle) })
	return handle
}

func TestStatuses(t *testing.T) {
	handle := opened(t)
	for _, c := range []struct {
		text string
		want Status
		hits string
	}{
		{"", Unchanged, ""},
		{"plain", Unchanged, ""},
		{secret, Redacted, `[{"rule":"env-secret-assignment","count":1}]`},
		{strings.Repeat(`{"secret":`, redact.MaxNesting+1) + "{}" + strings.Repeat("}", redact.MaxNesting+1), CoreFailure, ""},
		{strings.Repeat("a://b:c@ ", ReplyMaximum/40), TooLarge, ""},
	} {
		hits, result, status := Text(handle, c.text)
		if status != c.want || string(hits) != c.hits || (result != "") != (status == Redacted) {
			t.Errorf("%.20q: %d %s", c.text, status, hits)
		}
	}
	for _, c := range []struct {
		document, result string
		want             Status
	}{
		{`{"b":1.0,"a":[null,12345678901234567890]}`, "", Unchanged},
		{`{"token":"a1b2c3d4e5","n":1.0,"<":12345678901234567890}`, `{"<":12345678901234567890,"n":1.0,"token":"§"}`, Redacted},
		{`{"a":1,"a":2}`, "", Invalid},
		{`{"a":"\ud800"}`, "", Invalid},
		{`[1] 2`, "", Invalid},
		{``, "", Invalid},
	} {
		_, result, status := Value(handle, []byte(c.document))
		if i := strings.Index(result, "[REDACTED:"); i >= 0 {
			result = result[:i] + "§" + result[strings.IndexByte(result[i:], ']')+i+1:]
		}
		if status != c.want || result != c.result {
			t.Errorf("%s: %d %s", c.document, status, result)
		}
	}
}

func TestHandles(t *testing.T) {
	if Open([]byte("short"), "full-1") != 0 || Open(nil, "full-9") != 0 {
		t.Error("a refused key or profile has a handle")
	}
	first, second := opened(t), opened(t)
	Close(first)
	if _, _, status := Text(first, secret); status != Invalid {
		t.Errorf("closed handle: %d", status)
	}
	if _, _, status := Value(first, []byte("{}")); status != Invalid {
		t.Errorf("closed handle: %d", status)
	}
	if _, _, status := Text(second, secret); status != Redacted {
		t.Errorf("other handle: %d", status)
	}
}

// TestPanicIsARefusal: a redactor that is nil in the table panics in the engine.
func TestPanicIsARefusal(t *testing.T) {
	mu.Lock()
	last++
	broken := last
	open[broken] = &redact.Redactor{}
	mu.Unlock()
	defer Close(broken)
	if hits, result, status := Text(broken, secret); status != CoreFailure || hits != nil || result != "" {
		t.Errorf("status %d", status)
	}
}
