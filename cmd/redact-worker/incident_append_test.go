// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas
package main

import (
	"bytes"
	"encoding/base64"
	"github.com/superbiche/caviar/internal/spool"
	"github.com/superbiche/caviar/internal/wire"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func metadataRecord() []byte {
	return []byte(`{"specversion":"1.0","id":"12345678-1234-4123-8123-123456789012","source":"urn:caviar:instance:scratch","type":"me.superbiche.caviar.incident.v1","time":"2026-10-15T00:00:00Z","datacontenttype":"application/json","subject":null,"data":{"schema":"caviar-incident/1","kind":"redaction_failed","class":1,"prio":1,"pass":1,"consumer":"test","instance":"scratch","store_source":null,"trust_domain":"scratch","key_epoch":null,"identity":null,"rule_profile":null,"rule":null,"fingerprint":null,"count":1,"code":"unavailable","signal":null,"exposure":"unknown","context":{},"occurred_at":null,"observed_at":"2026-10-15T00:00:00Z","findings_omitted":0}}` + "\n")
}
func appendFrame(t *testing.T, path string, record []byte) *bytes.Buffer {
	t.Helper()
	var frame bytes.Buffer
	if e := wire.WriteFrame(&frame, map[string]any{"kind": "append", "directory": path, "record": base64.StdEncoding.EncodeToString(record)}, 16384); e != nil {
		t.Fatal(e)
	}
	return &frame
}
func TestKeylessAppendHelperValidatesMetadataAndReturnsAck(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	record := metadataRecord()
	var output bytes.Buffer
	if appendRun(appendFrame(t, root, record), &output) != 0 {
		t.Fatal("metadata append refused")
	}
	response, e := wire.ReadFrame(&output, 128)
	if e != nil || !fields(response, "status") || response["status"] != "written" {
		t.Fatal("invalid append ack")
	}
	actual, e := os.ReadFile(filepath.Join(root, spool.Active))
	if e != nil || !bytes.Equal(record, actual) {
		t.Fatal("record changed")
	}
	for _, bad := range [][]byte{bytes.Replace(record, []byte(`"context":{}`), []byte(`"context":{"value":"forbidden"}`), 1), bytes.Replace(record, []byte(`"data":{`), []byte(`"data":{"value":"forbidden",`), 1)} {
		if appendRun(appendFrame(t, root, bad), &output) == 0 {
			t.Fatal("payload field accepted")
		}
	}
	after, _ := os.ReadFile(filepath.Join(root, spool.Active))
	if !bytes.Equal(after, record) {
		t.Fatal("refused record persisted")
	}
}

type delayedInput struct{ release chan struct{} }

func (r delayedInput) Read(b []byte) (int, error) { <-r.release; return 0, wire.ErrInvalid }
func TestKeylessAppendHelperInputDeadline(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	// While the input stays open without a byte, only the 50 ms input deadline can
	// return a status, so the status is the bound; the guard only stops a hang,
	// since elapsed time on a loaded host proves nothing (#2688).
	status := make(chan int, 1)
	go func() { status <- appendRun(delayedInput{release}, new(bytes.Buffer)) }()
	select {
	case code := <-status:
		if code == 0 {
			t.Fatal("missing input reported as success")
		}
	case <-time.After(time.Minute):
		t.Fatal("helper input wait unbounded")
	}
}

func TestKeylessAppendHelperContentionIsRetryNotWriterFailure(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Join(root, spool.Lock), os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	defer unix.Flock(int(lock.Fd()), unix.LOCK_UN)
	var output bytes.Buffer
	if appendRun(appendFrame(t, root, metadataRecord()), &output) != 0 {
		t.Fatal("known contention lost its status")
	}
	response, err := wire.ReadFrame(&output, 128)
	if err != nil || response["status"] != "retry" {
		t.Fatal("known contention was not retryable")
	}
	if _, err = os.Stat(filepath.Join(root, spool.Active)); !os.IsNotExist(err) {
		t.Fatal("retry already wrote bytes")
	}
	_ = unix.Flock(int(lock.Fd()), unix.LOCK_UN)
	output.Reset()
	if appendRun(appendFrame(t, root, metadataRecord()), &output) != 0 {
		t.Fatal("released helper failed")
	}
	response, err = wire.ReadFrame(&output, 128)
	if err != nil || response["status"] != "written" {
		t.Fatal("released helper not written")
	}
}
