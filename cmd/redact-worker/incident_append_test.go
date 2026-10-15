// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package main

import (
	"bytes"
	"encoding/base64"
	"github.com/superbiche/caviar/internal/spool"
	"github.com/superbiche/caviar/internal/wire"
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
	before := time.Now()
	if appendRun(delayedInput{release}, new(bytes.Buffer)) == 0 || time.Since(before) > 150*time.Millisecond {
		t.Fatal("helper input wait unbounded")
	}
}
