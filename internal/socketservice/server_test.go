// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package socketservice

import (
	"context"
	"encoding/binary"
	"github.com/superbiche/caviar/internal/wire"
	"github.com/superbiche/caviar/redact"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestQueueCapAndWaitAreBounded(t *testing.T) {
	s := &server{idle: make(chan *workerSlot), queued: make(chan struct{}, 32)}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.filter(ctx, "text", "ordinary")
			if err == nil || err.Error() != "busy" {
				t.Error("queued call did not refuse busy")
			}
		}()
	}
	end := time.Now().Add(100 * time.Millisecond)
	for len(s.queued) != 32 && time.Now().Before(end) {
		time.Sleep(time.Millisecond)
	}
	if len(s.queued) != 32 {
		t.Fatal("queue did not reach test precondition")
	}
	start := time.Now()
	_, e := s.filter(ctx, "text", "ordinary")
	if e == nil || e.Error() != "busy" || time.Since(start) > 30*time.Millisecond {
		t.Fatal("full queue did not refuse immediately")
	}
	wg.Wait()
	if len(s.queued) != 0 {
		t.Fatal("queue reservation leaked")
	}
}
func TestSupervisorAdmissionSurvivesStoppedWorker(t *testing.T) {
	w := &worker{reaped: make(chan struct{})}
	slot := new(workerSlot)
	slot.value.Store(w)
	s := &server{slots: []*workerSlot{slot}}
	if !s.accepting() {
		t.Fatal("live test worker not healthy")
	}
	w.stopped.Store(true)
	if !s.accepting() {
		t.Fatal("stopped child closed supervisor admission")
	}
}

func TestArtifactIdentityRefusesBeforeSpawn(t *testing.T) {
	source := "0123456789abcdef0123456789abcdef01234567"
	options := Options{Workers: 1, Key: make([]byte, 32), Domain: "scratch", Epoch: "test", Identity: map[string]any{"release": "0.4.2", "rules": redact.RulesVersion, "source": source, "corpus": string(make([]byte, 64))}, ProfileDigest: redact.FullProfileDigest(source)}
	if e := Run(context.Background(), nil, options); e == nil || e.Error() != "artifact" {
		t.Fatal("invalid artifact was admitted")
	}
}
func TestInputBudgetRefusesBeforeReadingBody(t *testing.T) {
	root, e := os.MkdirTemp("/tmp", "caviar-budget-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(root)
	path := filepath.Join(root, "s")
	listener, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	peer, e := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer peer.Close()
	conn, e := listener.AcceptUnix()
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	var header [8]byte
	binary.BigEndian.PutUint64(header[:], requestMaximum)
	if _, e = peer.Write(header[:]); e != nil {
		t.Fatal(e)
	}
	s := new(server)
	s.bytes.Store(inputBudget)
	start := time.Now()
	_, reserved, e := s.read(conn, requestMaximum)
	if e == nil || e.Error() != "busy" || reserved != 0 || s.bytes.Load() != inputBudget || time.Since(start) > 200*time.Millisecond {
		t.Fatal("input budget failed to refuse without reading body")
	}
}

func TestLocalRequestOverflowDoesNotStopOrAdvanceWorker(t *testing.T) {
	w := &worker{generation: "0123456789abcdef0123456789abcdef"}
	_, err := w.filter(context.Background(), "text", strings.Repeat("x", wire.WorkerRequestMaximum))
	if err == nil || err.Error() != "request_too_large" || w.stopped.Load() || w.sequence != 0 {
		t.Fatal("local overflow poisoned worker")
	}
}
