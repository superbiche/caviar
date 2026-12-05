// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package spool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func sparse(t *testing.T, path string, size int64) {
	t.Helper()
	file, e := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer file.Close()
	if e = file.Truncate(size); e != nil {
		t.Fatal(e)
	}
	if size > 0 {
		if _, e = file.WriteAt([]byte{'\n'}, size-1); e != nil {
			t.Fatal(e)
		}
	}
}

// appendRetrying presents a record until it is written, as every writer does.
// ErrRetry promises that no byte was written. Under contention on a loaded host
// every attempt can end that way, the lock holder included when its rotation
// outlasts the 50 ms admission, so one attempt per writer proves nothing either
// way (#2512). The guard only stops a hung test.
func appendRetrying(root string, record []byte) error {
	for guard := time.Now().Add(time.Minute); ; time.Sleep(time.Millisecond) {
		err := Append(context.Background(), root, record)
		if !errors.Is(err, ErrRetry) || time.Now().After(guard) {
			return err
		}
	}
}
func TestAppendConcurrentAndImmutableRotation(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	sparse(t, filepath.Join(root, Active), int64(SegmentCap-1))
	var wg sync.WaitGroup
	results := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results <- appendRetrying(root, []byte(fmt.Sprintf("{\"writer\":%d}\n", i)))
		}(i)
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	files, e := filepath.Glob(filepath.Join(root, "segment-*.jsonl"))
	if e != nil || len(files) != 1 {
		t.Fatal("missing rotated segment")
	}
	before, e := os.ReadFile(files[0])
	if e != nil {
		t.Fatal(e)
	}
	// No record fits beside the fixture, so the first writer sealed it unchanged.
	fixture := make([]byte, SegmentCap-1)
	fixture[len(fixture)-1] = '\n'
	if !bytes.Equal(before, fixture) {
		t.Fatal("sealed segment is not the rotated fixture")
	}
	if e = appendRetrying(root, []byte("{\"tail\":1}\n")); e != nil {
		t.Fatal(e)
	}
	after, _ := os.ReadFile(files[0])
	if !bytes.Equal(before, after) {
		t.Fatal("sealed segment changed")
	}
	// Exactly the 16 records and the tail, each once and whole: an attempt that
	// returned ErrRetry wrote nothing, not even a fragment.
	active, _ := os.ReadFile(filepath.Join(root, Active))
	want := []string{"{\"tail\":1}"}
	for i := 0; i < 16; i++ {
		want = append(want, fmt.Sprintf("{\"writer\":%d}", i))
	}
	got := strings.Split(strings.TrimSuffix(string(active), "\n"), "\n")
	slices.Sort(got)
	slices.Sort(want)
	if !bytes.HasSuffix(active, []byte{'\n'}) || !slices.Equal(got, want) {
		t.Fatal("torn, duplicate, stray or lost record")
	}
}
func TestAppendExactByteBudget(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	record := []byte("{\"edge\":1}\n")
	for i := 0; i < 32; i++ {
		size := int64(SegmentCap)
		if i == 31 {
			size -= int64(len(record))
		}
		sparse(t, filepath.Join(root, fmt.Sprintf("segment-%032x.jsonl", i)), size)
	}
	// Retried like a writer: a single attempt can miss the 50 ms admission on a
	// loaded host, and ErrRetry is not the budget's refusal (#2512).
	if e := appendRetrying(root, record); e != nil {
		t.Fatal("exact edge refused")
	}
	if e := appendRetrying(root, record); !errors.Is(e, ErrPersistent) {
		t.Fatal("over-budget append not refused as persistent")
	}
	data, _ := os.ReadFile(filepath.Join(root, Active))
	if !bytes.Equal(data, record) {
		t.Fatal("refusal changed tail")
	}
}
func TestAppendLockIsNonblockingAndSymlinksRefuse(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	mutex, e := openFile(int(mustDirectory(t, root).Fd()), Lock, unix.O_RDWR|unix.O_CREAT)
	if e != nil {
		t.Fatal(e)
	}
	defer mutex.Close()
	if e = unix.Flock(int(mutex.Fd()), unix.LOCK_EX); e != nil {
		t.Fatal(e)
	}
	// Under a held lock only the 50 ms admission deadline returns ErrRetry, so
	// ErrRetry is the bound; the guard only stops a hang (a blocking lock), since
	// elapsed time on a loaded host proves nothing (#2512).
	held := make(chan error, 1)
	go func() { held <- Append(context.Background(), root, []byte("{}\n")) }()
	select {
	case e = <-held:
		if !errors.Is(e, ErrRetry) {
			t.Fatal("held lock not reported as retry")
		}
	case <-time.After(time.Minute):
		t.Fatal("lock wait not bounded")
	}
	_ = unix.Flock(int(mutex.Fd()), unix.LOCK_UN)
	if e = appendRetrying(root, []byte("{}\n")); e != nil {
		t.Fatal("released lock unavailable")
	}
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if e = os.Symlink(target, link); e != nil {
		t.Fatal(e)
	}
	if e = Append(context.Background(), filepath.Join(link, "must-not-create"), []byte("{}\n")); e == nil {
		t.Fatal("ancestor symlink accepted")
	}
	if _, e = os.Stat(filepath.Join(target, "must-not-create")); !os.IsNotExist(e) {
		t.Fatal("followed symlink before refusing")
	}
}
func mustDirectory(t *testing.T, path string) *os.File {
	t.Helper()
	dir, e := directory(path)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { dir.Close() })
	return dir
}
