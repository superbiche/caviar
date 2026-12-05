// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package egress

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"github.com/superbiche/caviar/internal/wire"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// settle waits until the writer has accounted for n records, written or failed.
// Delivery runs on the writer's goroutine and includes fsync, which a loaded
// host can stretch past any short wait (#2512). The guard only stops a hung test.
func settle(t *testing.T, w *Writer, n uint64) {
	t.Helper()
	for guard := time.Now().Add(time.Minute); ; time.Sleep(time.Millisecond) {
		if written, failed := w.Health(); written+failed >= n {
			return
		}
		if time.Now().After(guard) {
			t.Fatal("writer did not settle")
		}
	}
}

// opens counts the opens of path from now on. Every spool.Append opens the
// lock file before it tries the lock, so while the test holds the lock a
// second open means that an attempt ended with ErrRetry and the writer tried
// again: the contention the test claims, seen rather than slept for (#2512).
// Closes are watched too, only so that inotify never merges two unread opens
// into one event.
func opens(t *testing.T, path string) func() int64 {
	t.Helper()
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = unix.InotifyAddWatch(fd, path, unix.IN_OPEN|unix.IN_CLOSE_WRITE|unix.IN_CLOSE_NOWRITE); err != nil {
		unix.Close(fd)
		t.Fatal(err)
	}
	events := os.NewFile(uintptr(fd), "inotify")
	t.Cleanup(func() { events.Close() })
	var count atomic.Int64
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := events.Read(buf)
			if err != nil {
				return
			}
			for off := 0; off+unix.SizeofInotifyEvent <= n; {
				if binary.NativeEndian.Uint32(buf[off+4:])&unix.IN_OPEN != 0 {
					count.Add(1)
				}
				off += unix.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(buf[off+12:]))
			}
		}
	}()
	return count.Load
}

// drained waits for a closed writer's goroutine to finish its queue. Close
// itself waits at most 50 ms, which promises nothing about the disk.
func drained(t *testing.T, w *Writer) {
	t.Helper()
	select {
	case <-w.done:
	case <-time.After(time.Minute):
		t.Fatal("writer did not drain")
	}
}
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
	attempts := opens(t, filepath.Join(root, ".append.lock"))
	kind := Incident{Kind: "redaction_failed", Priority: 1}
	for i := 0; i < 2; i++ {
		if w.Emit(kind, nil).Status != "queued" {
			t.Fatal("enqueue refused")
		}
	}
	for guard := time.Now().Add(time.Minute); attempts() < 2; time.Sleep(time.Millisecond) {
		if time.Now().After(guard) {
			t.Fatal("writer never met the held lock")
		}
	}
	if written, failed := w.Health(); written != 0 || failed != 0 || w.blocked.Load() != 0 {
		t.Fatal("contention failed a queued event")
	}
	_ = unix.Flock(int(fd.Fd()), unix.LOCK_UN)
	settle(t, w, 2)
	if written, failed := w.Health(); written != 2 || failed != 0 {
		t.Fatal("queued records did not resume")
	}
	if w.Emit(Incident{Kind: "metadata_incomplete", Priority: 1, Signal: stringPointer("findings_omitted"), FindingsOmitted: 3}, nil).Status != "queued" {
		t.Fatal("incomplete metadata schema refused")
	}
	settle(t, w, 3)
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
	settle(t, w, 1)
	raw, err := os.ReadFile(filepath.Join(root, "sink/events.open.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var e event
	if json.Unmarshal(raw, &e) != nil || e.Data.Kind != "metadata_incomplete" || e.Data.Signal == nil || *e.Data.Signal != "findings_omitted" || e.Data.FindingsOmitted != 3 || e.Data.Fingerprint != nil {
		t.Fatal("wrong incomplete metadata event")
	}
}
