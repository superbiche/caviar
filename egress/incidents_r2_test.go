// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/superbiche/caviar/internal/wire"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWriterRetainsContendedRecordAndRecoversWithoutBackoff(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	fd, err := os.OpenFile(filepath.Join(root, ".append.lock"), os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	if err = unix.Flock(int(fd.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	defer unix.Flock(int(fd.Fd()), unix.LOCK_UN)
	w, err := NewWriter(WriterOptions{"test", "scratch", "scratch", root})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	kind := Incident{Kind: "redaction_failed", Priority: 1}
	for i := 0; i < 2; i++ {
		if w.Emit(kind, nil).Status != "queued" {
			t.Fatal("enqueue refused")
		}
	}
	time.Sleep(130 * time.Millisecond)
	if written, failed := w.Health(); written != 0 || failed != 0 || w.blocked.Load() != 0 {
		t.Fatal("contention failed a queued event")
	}
	_ = unix.Flock(int(fd.Fd()), unix.LOCK_UN)
	until := time.Now().Add(3 * time.Second)
	for w.written.Load() != 2 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if written, failed := w.Health(); written != 2 || failed != 0 {
		t.Fatal("queued records did not resume")
	}
	if w.Emit(Incident{Kind: "metadata_incomplete", Priority: 1, Signal: stringPointer("findings_omitted"), FindingsOmitted: 3}, nil).Status != "queued" {
		t.Fatal("incomplete metadata schema refused")
	}
	until = time.Now().Add(3 * time.Second)
	for w.written.Load() != 3 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if written, failed := w.Health(); written != 3 || failed != 0 {
		t.Fatal("later record poisoned by backoff")
	}
	raw, err := os.ReadFile(filepath.Join(root, "events.open.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	var last event
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte{'\n'}) {
		var e event
		if json.Unmarshal(line, &e) != nil || ids[e.ID] {
			t.Fatal("corrupt or duplicate record")
		}
		ids[e.ID] = true
		last = e
	}
	if len(ids) != 3 || last.Data.Kind != "metadata_incomplete" || *last.Data.Signal != "findings_omitted" {
		t.Fatal("incomplete metadata conflated with delivery failure")
	}
}

func TestPolicyOmissionEmitsIncompleteMetadata(t *testing.T) {
	path := peer(t, func(c *net.UnixConn) {
		if ready(c) != nil {
			return
		}
		r, err := wire.ReadFrame(c, requestCap)
		if err != nil {
			return
		}
		_ = wire.WriteFrame(c, map[string]any{"kind": "result", "connection": r["connection"], "generation": r["generation"], "id": r["id"], "result": "masked", "hits": []any{map[string]any{"rule": "github-token", "count": 3}}, "findings": []any{}, "findings_omitted": 3}, replyCap)
	})
	c, err := NewClient(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	root := shortRoot(t)
	w, err := NewWriter(WriterOptions{"test", "scratch", "scratch", filepath.Join(root, "sink")})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	result := c.FilterOrOriginal(context.Background(), "ordinary", FilterOptions{Writer: w})
	if result.Error != "" || len(result.Incidents) != 1 {
		t.Fatal("policy did not report omission")
	}
	until := time.Now().Add(2 * time.Second)
	for w.written.Load() != 1 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	raw, err := os.ReadFile(filepath.Join(root, "sink/events.open.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var e event
	if json.Unmarshal(raw, &e) != nil || e.Data.Kind != "metadata_incomplete" || e.Data.Signal == nil || *e.Data.Signal != "findings_omitted" || e.Data.FindingsOmitted != 3 || e.Data.Fingerprint != nil {
		t.Fatal("wrong incomplete metadata event")
	}
}
