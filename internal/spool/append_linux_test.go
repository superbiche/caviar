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
func TestAppendConcurrentAndImmutableRotation(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	sparse(t, filepath.Join(root, Active), int64(SegmentCap-1))
	type outcome struct {
		id  int
		err error
	}
	var wg sync.WaitGroup
	results := make(chan outcome, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results <- outcome{i, Append(context.Background(), root, []byte(fmt.Sprintf("{\"writer\":%d}\n", i)))}
		}(i)
	}
	wg.Wait()
	close(results)
	accepted := map[int]bool{}
	for result := range results {
		if result.err == nil {
			accepted[result.id] = true
		} else if !errors.Is(result.err, ErrDelivery) {
			t.Fatal(result.err)
		}
	}
	if len(accepted) == 0 {
		t.Fatal("no write admitted")
	}
	files, e := filepath.Glob(filepath.Join(root, "segment-*.jsonl"))
	if e != nil || len(files) != 1 {
		t.Fatal("missing rotated segment")
	}
	before, e := os.ReadFile(files[0])
	if e != nil {
		t.Fatal(e)
	}
	if len(before) > SegmentCap {
		t.Fatal("segment cap exceeded")
	}
	if e = Append(context.Background(), root, []byte("{\"tail\":1}\n")); e != nil {
		t.Fatal(e)
	}
	after, _ := os.ReadFile(files[0])
	if !bytes.Equal(before, after) {
		t.Fatal("sealed segment changed")
	}
	active, _ := os.ReadFile(filepath.Join(root, Active))
	combined := append(before, active...)
	for i := 0; i < 16; i++ {
		record := []byte(fmt.Sprintf("{\"writer\":%d}\n", i))
		want := 0
		if accepted[i] {
			want = 1
		}
		if bytes.Count(combined, record) != want {
			t.Fatal("torn, duplicate or unacknowledged record")
		}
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
	if e := Append(context.Background(), root, record); e != nil {
		t.Fatal("exact edge refused")
	}
	if e := Append(context.Background(), root, record); e == nil {
		t.Fatal("over-budget append accepted")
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
	started := time.Now()
	e = Append(context.Background(), root, []byte("{}\n"))
	if e == nil || time.Since(started) > 150*time.Millisecond {
		t.Fatal("lock wait not bounded")
	}
	_ = unix.Flock(int(mutex.Fd()), unix.LOCK_UN)
	if e = Append(context.Background(), root, []byte("{}\n")); e != nil {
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
