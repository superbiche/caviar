// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package socketservice

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestAdmissionSkipsDeadSlotAndWaitsForRecovery(t *testing.T) {
	dead, live := new(workerSlot), new(workerSlot)
	w := &worker{reaped: make(chan struct{})}
	live.value.Store(w)
	s := &server{slots: []*workerSlot{dead, live}, idle: make(chan *workerSlot, 2)}
	s.idle <- dead
	s.idle <- live
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	slot, got, err := s.takeLiveSlot(context.Background(), timer.C)
	if err != nil || slot != live || got != w || len(s.idle) != 1 {
		t.Fatal("dead slot hid live sibling or leaked token")
	}
	s.idle <- slot
	live.value.Store(nil)
	updated := make(chan struct{})
	go func() {
		time.Sleep(20 * time.Millisecond)
		dead.value.Store(w)
		close(updated)
	}()
	slot, got, err = s.takeLiveSlot(context.Background(), timer.C)
	<-updated
	if err != nil || slot != dead || got != w {
		t.Fatal("ordinary recovery refused within admission budget")
	}
	s.idle <- slot
	dead.value.Store(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer cancel()
	_, _, err = s.takeLiveSlot(ctx, timer.C)
	if err == nil || err.Error() != "deadline" || len(s.idle) != 2 {
		t.Fatal("canceled admission lost token or ignored deadline")
	}
}

func TestRecoveryFailedStartsBackOffAndTerminate(t *testing.T) {
	slot := new(workerSlot)
	s := &server{options: Options{Executable: filepath.Join(t.TempDir(), "missing")}, slots: []*workerSlot{slot}, spawnGate: make(chan struct{}, 1)}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	started := time.Now()
	err := s.recoverSlot(ctx, slot)
	elapsed := time.Since(started)
	if err == nil || err.Error() != "worker_failure" || elapsed < 700*time.Millisecond || elapsed > 2500*time.Millisecond || slot.value.Load() != nil {
		t.Fatal("five failed starts did not back off then terminate")
	}
}

func TestDrainCancelsRecoveryDuringStartAndReaps(t *testing.T) {
	root := t.TempDir()
	pidfile := filepath.Join(root, "pid")
	binary := filepath.Join(root, "blocked-start")
	// A scratch executable stalls before the framed ready response. PID only;
	// no credential is read, printed, or passed in argv/environment.
	script := "#!/bin/sh\nprintf '%s' $$ > '" + pidfile + "'\nexec /usr/bin/sleep 60\n"
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	slot := new(workerSlot)
	s := &server{options: Options{Executable: binary, Key: make([]byte, 32)}, slots: []*workerSlot{slot}, spawnGate: make(chan struct{}, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.recoverSlot(ctx, slot) }()
	var pid int
	end := time.Now().Add(time.Second)
	for time.Now().Before(end) {
		if raw, err := os.ReadFile(pidfile); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
			if pid > 0 {
				break
			}
		}
		time.Sleep(time.Millisecond)
	}
	if pid < 1 {
		cancel()
		<-done
		t.Fatal("scratch start did not reach blocked-ready branch")
	}
	s.draining.Store(true)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal("drain counted as persistent start failure")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("drain did not interrupt start")
	}
	w := slot.value.Load()
	if w == nil {
		t.Fatal("started child was not retained for reaping")
	}
	select {
	case <-w.reaped:
	case <-time.After(time.Second):
		t.Fatal("blocked child not reaped")
	}
	if syscall.Kill(pid, 0) != syscall.ESRCH {
		t.Fatal("scratch child survived drain")
	}
}

func TestHealthLiveCountUsesRecoveryPointers(t *testing.T) {
	slots := []*workerSlot{new(workerSlot), new(workerSlot), new(workerSlot)}
	stopped := &worker{reaped: make(chan struct{})}
	stopped.stopped.Store(true)
	slots[0].value.Store(stopped)
	reaped := &worker{reaped: make(chan struct{})}
	close(reaped.reaped)
	slots[1].value.Store(reaped)
	s := &server{slots: slots}
	if !s.accepting() || s.liveWorkers() != 0 {
		t.Fatal("health liveness or init admission incorrect")
	}
	slots[2].value.Store(&worker{reaped: make(chan struct{})})
	if s.liveWorkers() != 1 {
		t.Fatal("live sibling was not counted")
	}
}
