// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package egress

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/superbiche/caviar/internal/wire"
)

func TestHealthValidatesLiveCountAndRefusesTotalLoss(t *testing.T) {
	for _, vector := range []struct {
		name, status, code string
		live, workers      any
	}{
		{"ready", "ready", "", 2, 2},
		{"partial", "degraded", "", 1, 2},
		{"empty", "degraded", "unavailable", 0, 2},
		{"wrong-status", "ready", "protocol", 1, 2},
		{"boolean", "degraded", "protocol", true, 2},
		{"count-cap", "ready", "protocol", 33, 33},
	} {
		t.Run(vector.name, func(t *testing.T) {
			path := peer(t, func(c *net.UnixConn) {
				if ready(c) != nil {
					return
				}
				r, err := wire.ReadFrame(c, 16384)
				if err != nil {
					return
				}
				_ = wire.WriteFrame(c, map[string]any{"kind": "health", "connection": r["connection"], "generation": r["generation"], "id": r["id"], "status": vector.status, "live_workers": vector.live, "workers": vector.workers, "identity": object(ExpectedIdentity()), "rule_profile": object(selectedProfile()), "key_scope": map[string]any{"domain": "scratch", "epoch": "test"}}, 16384)
			})
			client, err := NewClient(path, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			identity, err := client.Health(context.Background())
			if vector.code == "" {
				if err != nil || identity != ExpectedIdentity() {
					t.Fatal("healthy identity changed")
				}
			} else {
				var failure *Error
				if !errors.As(err, &failure) || failure.Code != vector.code {
					t.Fatal("wrong health refusal")
				}
			}
		})
	}
}
