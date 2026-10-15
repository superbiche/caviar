// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"time"

	"github.com/superbiche/caviar/egress"
	"github.com/superbiche/caviar/internal/spool"
	"github.com/superbiche/caviar/internal/wire"
)

// Input admission is bounded separately. A timeout must never report a safe
// retry while an append goroutine could already have written the record.
func appendRun(input io.Reader, output io.Writer) (code int) {
	defer func() {
		if recover() != nil {
			code = 1
		}
	}()
	type request struct {
		directory string
		record    []byte
		valid     bool
	}
	done := make(chan request, 1)
	go func() {
		defer func() {
			if recover() != nil {
				done <- request{}
			}
		}()
		m, err := wire.ReadFrame(input, 16384)
		if err != nil || !fields(m, "kind", "directory", "record") || m["kind"] != "append" {
			done <- request{}
			return
		}
		var tail [1]byte
		if n, err := input.Read(tail[:]); n != 0 || err != io.EOF {
			done <- request{}
			return
		}
		directory, ok := m["directory"].(string)
		encoded, valid := m["record"].(string)
		if !ok || !valid || len(encoded) > 10924 {
			done <- request{}
			return
		}
		record, err := base64.StdEncoding.Strict().DecodeString(encoded)
		done <- request{directory, record, err == nil}
	}()
	timer := time.NewTimer(50 * time.Millisecond)
	defer timer.Stop()
	var req request
	select {
	case req = <-done:
	case <-timer.C:
		return 1
	}
	if !req.valid {
		return 1
	}
	err := egress.AppendIncidentRecord(context.Background(), req.directory, req.record)
	var invalid *egress.Error
	if errors.As(err, &invalid) {
		return 1
	} // closed-schema rejection, no append
	status := "written"
	if errors.Is(err, spool.ErrRetry) {
		status = "retry"
	} else if spool.IsPersistent(err) {
		status = "blocked"
	} else if err != nil {
		status = "failed"
	}
	if wire.WriteFrame(output, map[string]any{"status": status}, 128) != nil {
		return 1
	}
	return 0
}
