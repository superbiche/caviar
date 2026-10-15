// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package main

import (
	"context"
	"encoding/base64"
	"io"
	"time"

	"github.com/superbiche/caviar/egress"
	"github.com/superbiche/caviar/internal/wire"
)

// appendRun uses only stdin metadata, never credentials or environment keys.
// Its deadline includes framed input; a silent caller cannot retain a helper.
func appendRun(input io.Reader, output io.Writer) (code int) {
	defer func() {
		if recover() != nil {
			code = 1
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		defer func() {
			if recover() != nil {
				done <- wire.ErrInvalid
			}
		}()
		request, err := wire.ReadFrame(input, 16384)
		if err != nil || !fields(request, "kind", "directory", "record") || request["kind"] != "append" {
			done <- wire.ErrInvalid
			return
		}
		var tail [1]byte
		if n, err := input.Read(tail[:]); n != 0 || err != io.EOF {
			done <- wire.ErrInvalid
			return
		}
		directory, ok := request["directory"].(string)
		encoded, valid := request["record"].(string)
		if !ok || !valid || len(encoded) > 10924 {
			done <- wire.ErrInvalid
			return
		}
		record, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err == nil {
			err = egress.AppendIncidentRecord(ctx, directory, record)
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil && ctx.Err() == nil {
			if wire.WriteFrame(output, map[string]any{"status": "written"}, 128) == nil {
				return 0
			}
		}
	case <-ctx.Done():
	}
	// Fixed metadata only; never render input, a path or an OS error.
	return 1
}
