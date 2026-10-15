// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package socketservice

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/superbiche/caviar/internal/wire"
)

// Each worker has a single admitted caller. Its owner alone closes/reaps it.
type worker struct {
	cmd        *exec.Cmd
	input      io.WriteCloser
	output     io.ReadCloser
	generation string
	sequence   uint64
	started    time.Time
	once       sync.Once
	stopped    atomic.Bool
	reaped     chan struct{}
}

func (w *worker) live() bool {
	if w == nil || w.stopped.Load() {
		return false
	}
	select {
	case <-w.reaped:
		return false
	default:
		return true
	}
}

func token() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}
func (w *worker) stop() {
	w.once.Do(func() {
		w.stopped.Store(true)
		if w.cmd.Process != nil {
			_ = w.cmd.Process.Kill()
		}
		_ = w.input.Close()
		_ = w.output.Close()
	})
}
func (w *worker) exchange(ctx context.Context, request map[string]any) (map[string]any, error) {
	frame, err := wire.Frame(request, wire.WorkerRequestMaximum)
	if err != nil {
		if errors.Is(err, wire.ErrTooLarge) {
			return nil, errors.New("request_too_large")
		}
		return nil, errors.New("worker_failure")
	}
	return w.exchangeFrame(ctx, frame)
}
func (w *worker) exchangeFrame(ctx context.Context, frame []byte) (map[string]any, error) {
	if ctx.Err() != nil {
		w.stop()
		return nil, errors.New("deadline")
	}
	if cutoff, ok := ctx.Deadline(); ok && !time.Now().Before(cutoff) {
		w.stop()
		return nil, errors.New("deadline")
	}
	type result struct {
		value map[string]any
		err   error
	}
	done := make(chan result, 1)
	go func() {
		if _, err := io.Copy(w.input, bytes.NewReader(frame)); err != nil {
			done <- result{nil, err}
			return
		}
		value, err := wire.ReadFrame(w.output, 8<<20)
		done <- result{value, err}
	}()
	select {
	case got := <-done:
		if ctx.Err() != nil {
			w.stop()
			return nil, errors.New("deadline")
		}
		if cutoff, ok := ctx.Deadline(); ok && !time.Now().Before(cutoff) {
			w.stop()
			return nil, errors.New("deadline")
		}
		if got.err != nil {
			w.stop()
			return nil, errors.New("worker_failure")
		}
		return got.value, nil
	case <-ctx.Done():
		w.stop()
		return nil, errors.New("deadline")
	}
}
func startWorker(ctx context.Context, path string, key []byte, identity map[string]any) (*worker, error) {
	cmd := exec.Command(path)
	cmd.Env = []string{"GOMAXPROCS=1"}
	cmd.Stderr = io.Discard
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, errors.New("artifact")
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		_ = input.Close()
		return nil, errors.New("artifact")
	}
	w := &worker{cmd: cmd, input: input, output: output, generation: token(), reaped: make(chan struct{})}
	if w.generation == "" {
		_ = input.Close()
		_ = output.Close()
		return nil, errors.New("artifact")
	}
	if err = cmd.Start(); err != nil {
		_ = input.Close()
		_ = output.Close()
		return nil, errors.New("artifact")
	}
	w.started = time.Now()
	go func() { _ = cmd.Wait(); close(w.reaped) }()
	request := map[string]any{"kind": "init", "generation": w.generation, "protocol": 2, "plain": false, "key": base64.StdEncoding.EncodeToString(key)}
	ready, err := w.exchange(ctx, request)
	if err != nil {
		w.stop()
		return w, errors.New("artifact")
	}
	expected := make(map[string]any, len(identity)+3)
	for k, v := range identity {
		expected[k] = v
	}
	expected["protocol"] = json.Number("2")
	expected["kind"] = "ready"
	expected["generation"] = w.generation
	if !reflect.DeepEqual(ready, expected) {
		w.stop()
		return w, errors.New("artifact")
	}
	return w, nil
}
func (w *worker) filter(ctx context.Context, mode string, value any, profiles ...string) (map[string]any, error) {
	next := w.sequence + 1
	id := strconv.FormatUint(next, 10)
	request := map[string]any{"kind": "redact", "generation": w.generation, "id": id, "mode": mode, mode: value}
	name := "full-1"
	if len(profiles) > 0 {
		name = profiles[0]
	}
	request["rule_profile"] = name
	frame, err := wire.Frame(request, wire.WorkerRequestMaximum)
	if err != nil {
		return nil, errors.New("request_too_large")
	}
	w.sequence = next
	result, err := w.exchangeFrame(ctx, frame)
	if err != nil {
		return nil, err
	}
	if result["generation"] != w.generation || result["id"] != id || result["kind"] != "result" {
		w.stop()
		return nil, errors.New("worker_failure")
	}
	if code, ok := result["error"].(string); ok {
		if len(result) == 4 && (code == "core_failure" || code == "response_too_large") {
			return nil, errors.New(code)
		}
		w.stop()
		return nil, errors.New("worker_failure")
	}
	if !exact(result, "kind", "generation", "id", "result", "hits", "findings", "findings_omitted") {
		w.stop()
		return nil, errors.New("worker_failure")
	}
	return result, nil
}
