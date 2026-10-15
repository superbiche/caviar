// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package wire

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestFramesDoNotInflateHTMLAndPrivateUnicodeHeadroom(t *testing.T) {
	html := strings.Repeat("<>&", ((2<<20)-512)/3)
	frame, err := Frame(map[string]any{"text": html}, 2<<20)
	if err != nil || bytes.Contains(frame, []byte(`\u003c`)) {
		t.Fatal("HTML frame inflated")
	}
	m, err := ReadFrame(bytes.NewReader(frame), 2<<20)
	if err != nil || m["text"] != html {
		t.Fatal("HTML frame changed")
	}
	separator := strings.Repeat("\u2028", ((2<<20)-512)/3)
	if _, err = Frame(map[string]any{"text": separator}, 2<<20); !errors.Is(err, ErrTooLarge) {
		t.Fatal("separator precondition changed")
	}
	frame, err = Frame(map[string]any{"text": separator}, WorkerRequestMaximum)
	if err != nil {
		t.Fatal("private canonical headroom insufficient")
	}
	m, err = ReadFrame(bytes.NewReader(frame), WorkerRequestMaximum)
	if err != nil || m["text"] != separator {
		t.Fatal("separator frame changed")
	}
	var out bytes.Buffer
	if !errors.Is(WriteFrame(&out, map[string]any{"text": html}, 16), ErrTooLarge) || out.Len() != 0 {
		t.Fatal("overflow wrote a partial frame")
	}
}
