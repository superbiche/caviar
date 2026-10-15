// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/superbiche/caviar/internal/wire"
)

func TestPolicyBurstMarkerFirstAndFinalDespiteSinkRefusal(t *testing.T) {
	for _, filled := range []int{0, 4, 64} {
		t.Run(fmt.Sprint(filled), func(t *testing.T) {
			path := peer(t, func(c *net.UnixConn) {
				if ready(c) != nil {
					return
				}
				r, err := wire.ReadFrame(c, requestCap)
				if err != nil {
					return
				}
				findings := []any{}
				for i := 0; i < 70; i++ {
					findings = append(findings, map[string]any{"rule": "github-token", "fingerprint": fmt.Sprintf("hmac-sha256:v1:%064x", i), "count": 1})
				}
				_ = wire.WriteFrame(c, map[string]any{"kind": "result", "connection": r["connection"], "generation": r["generation"], "id": r["id"], "result": "masked", "hits": []any{map[string]any{"rule": "github-token", "count": 73}}, "findings": findings, "findings_omitted": 3}, replyCap)
			})
			c, err := NewClient(path, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			w, err := NewWriter(WriterOptions{"test", "scratch", "scratch", t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			// Retain the actual bounded queue without starting asynchronous disk work.
			w.started = true
			defer func() { close(w.done); w.Close() }()
			for i := 0; i < filled; i++ {
				if w.Emit(Incident{Kind: "redaction_failed", Priority: 1}, nil).Status != "queued" {
					t.Fatal("prefill failed")
				}
			}
			result := c.FilterOrOriginal(context.Background(), "ordinary", FilterOptions{Writer: w})
			if result.Error != "" || len(result.Incidents) != 64 {
				t.Fatalf("burst refused: %s, %d", result.Error, len(result.Incidents))
			}
			failed := 0
			for _, d := range result.Incidents {
				if d.Status == "failed" {
					failed++
				}
			}
			if failed != filled {
				t.Fatalf("wrong truthful delivery failure count: %d", failed)
			}
			for i := 0; i < filled; i++ {
				<-w.queue
			}
			if filled == 64 {
				if result.Incidents[0].Status != "failed" {
					t.Fatal("full queue marker must fail normally")
				}
				return
			}
			for i := 0; i < 64-filled; i++ {
				var e event
				if json.Unmarshal(<-w.queue, &e) != nil {
					t.Fatal("invalid event")
				}
				if i == 0 {
					if e.Data.Kind != "metadata_incomplete" || e.Data.Count != 10 || e.Data.FindingsOmitted != 10 {
						t.Fatal("marker not first/final")
					}
				} else if e.Data.Kind != "secret_observed" {
					t.Fatal("unexpected later marker")
				}
			}
		})
	}
}
