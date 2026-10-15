// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package socketservice

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"reflect"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/superbiche/caviar/internal/wire"
	"github.com/superbiche/caviar/redact"
)

const socketProfile = "egress-socket-1"
const requestMaximum = 2 << 20
const responseMaximum = 8 << 20
const inputBudget = 16 << 20
const recoveryFailureLimit = 5

var tokenPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
var namePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// Options are deployment settings. No request can change worker path, key or limits.
type Options struct {
	Executable    string
	Identity      map[string]any
	ProfileDigest string
	Key           []byte
	Domain, Epoch string
	Workers       int
}

type workerSlot struct{ value atomic.Pointer[worker] }
type server struct {
	options     Options
	generation  string
	slots       []*workerSlot
	idle        chan *workerSlot
	queued      chan struct{}
	connections chan struct{}
	bytes       atomic.Int64
	draining    atomic.Bool
	spawnGate   chan struct{}
	mu          sync.Mutex
	peers       map[*net.UnixConn]struct{}
	wg          sync.WaitGroup
}

func exact(m map[string]any, names ...string) bool {
	if len(m) != len(names) {
		return false
	}
	for _, name := range names {
		if _, ok := m[name]; !ok {
			return false
		}
	}
	return true
}
func (s *server) read(connection *net.UnixConn, maximum uint64) (map[string]any, int64, error) {
	_ = connection.SetReadDeadline(time.Now().Add(60 * time.Second))
	var header [8]byte
	if _, err := io.ReadFull(connection, header[:]); err != nil {
		return nil, 0, err
	}
	size := binary.BigEndian.Uint64(header[:])
	if size == 0 || size > maximum {
		return nil, 0, wire.ErrInvalid
	}
	n := int64(size)
	if s.bytes.Add(n) > inputBudget {
		s.bytes.Add(-n)
		return nil, 0, errors.New("busy")
	}
	_ = connection.SetReadDeadline(time.Now().Add(time.Second))
	body := make([]byte, int(size))
	if _, err := io.ReadFull(connection, body); err != nil {
		s.bytes.Add(-n)
		return nil, 0, err
	}
	value, err := wire.Decode(body)
	if err != nil {
		s.bytes.Add(-n)
		return nil, 0, err
	}
	object, ok := value.(map[string]any)
	if !ok {
		s.bytes.Add(-n)
		return nil, 0, wire.ErrInvalid
	}
	return object, n, nil
}
func (s *server) write(connection *net.UnixConn, reply map[string]any, deadline time.Time) error {
	if !deadline.After(time.Now()) {
		return errors.New("deadline")
	}
	if maximum := time.Now().Add(time.Second); deadline.After(maximum) {
		deadline = maximum
	}
	_ = connection.SetWriteDeadline(deadline)
	return wire.WriteFrame(connection, reply, responseMaximum)
}

// A verified supervisor remains ready while bounded recovery replaces children.
func (s *server) accepting() bool { return !s.draining.Load() }

func (s *server) liveWorkers() int {
	live := 0
	for _, slot := range s.slots {
		if slot.value.Load().live() {
			live++
		}
	}
	return live
}

func (s *server) recoverSlot(ctx context.Context, slot *workerSlot) error {
	backoff := 25 * time.Millisecond
	failedStarts := 0
	for {
		if w := slot.value.Load(); w != nil {
			select {
			case <-w.reaped:
				slot.value.CompareAndSwap(w, nil)
				// Failed starts already advanced their backoff below.
				if failedStarts == 0 {
					if time.Since(w.started) < time.Second {
						backoff *= 2
						if backoff > time.Second {
							backoff = time.Second
						}
					} else {
						backoff = 25 * time.Millisecond
					}
				}
			case <-ctx.Done():
				return nil
			}
		}
		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return nil
		}
		if ctx.Err() != nil || s.draining.Load() {
			return nil
		}
		select {
		case s.spawnGate <- struct{}{}:
		case <-ctx.Done():
			return nil
		}
		if ctx.Err() != nil || s.draining.Load() {
			<-s.spawnGate
			return nil
		}
		attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
		w, err := startWorker(attempt, s.options.Executable, s.options.Key, s.options.Identity)
		cancel()
		if w != nil {
			slot.value.Store(w)
		}
		<-s.spawnGate
		if ctx.Err() != nil || s.draining.Load() {
			return nil
		}
		if err != nil {
			failedStarts++
			if failedStarts == recoveryFailureLimit {
				return errors.New("worker_failure")
			}
			backoff *= 2
			if backoff > time.Second {
				backoff = time.Second
			}
		} else {
			failedStarts = 0
		}
	}
}

// Borrow each idle token at most once per scan; a dead slot never hides a live
// sibling. Recovery updates the same slot pointers without owning idle tokens.
func (s *server) takeLiveSlot(ctx context.Context, timeout <-chan time.Time) (*workerSlot, *worker, error) {
	held := make([]*workerSlot, 0, len(s.slots))
	restore := func() {
		for _, slot := range held {
			s.idle <- slot
		}
		held = held[:0]
	}
	for {
		if s.draining.Load() {
			return nil, nil, errors.New("unavailable")
		}
		var slot *workerSlot
		select {
		case slot = <-s.idle:
		case <-timeout:
			return nil, nil, errors.New("busy")
		case <-ctx.Done():
			return nil, nil, errors.New("deadline")
		}
	scan:
		for {
			w := slot.value.Load()
			if w.live() {
				restore()
				return slot, w, nil
			}
			held = append(held, slot)
			select {
			case slot = <-s.idle:
			default:
				break scan
			}
		}
		restore()
		// No live idle child. Wait within the existing admission budget rather
		// than spin on dead tokens or refuse during ordinary bounded recovery.
		pause := time.NewTimer(5 * time.Millisecond)
		select {
		case <-pause.C:
		case <-timeout:
			pause.Stop()
			return nil, nil, errors.New("busy")
		case <-ctx.Done():
			pause.Stop()
			return nil, nil, errors.New("deadline")
		}
	}
}
func (s *server) filter(ctx context.Context, mode string, value any, profiles ...string) (map[string]any, error) {
	if s.draining.Load() {
		return nil, errors.New("unavailable")
	}
	select {
	case s.queued <- struct{}{}:
	default:
		return nil, errors.New("busy")
	}
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	slot, w, admissionError := s.takeLiveSlot(ctx, timer.C)
	<-s.queued
	if admissionError != nil {
		return nil, admissionError
	}
	defer func() { s.idle <- slot }()
	if s.draining.Load() {
		return nil, errors.New("unavailable")
	}
	if ctx.Err() != nil {
		return nil, errors.New("deadline")
	}
	execution, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	result, err := w.filter(execution, mode, value, profiles...)
	if err != nil && err.Error() != "request_too_large" && err.Error() != "response_too_large" {
		w.stop()
		// A replacement is forbidden until this process actually reaped.
		// Retain the pointer on slow reap; a later call waits/refuses, never overspawns.
		select {
		case <-w.reaped:
			slot.value.CompareAndSwap(w, nil)
		case <-execution.Done():
		}
	}
	return result, err
}
func (s *server) peer(connection *net.UnixConn) {
	defer s.wg.Done()
	defer func() {
		_ = connection.Close()
		<-s.connections
		s.mu.Lock()
		delete(s.peers, connection)
		s.mu.Unlock()
	}()
	if !SameUser(connection) {
		return
	}
	init, n, err := s.read(connection, 16384)
	if err != nil {
		return
	}
	s.bytes.Add(-n)
	if !exact(init, "kind", "profile", "connection", "identity", "rule_profile") || init["kind"] != "init" || init["profile"] != socketProfile {
		return
	}
	client, ok := init["connection"].(string)
	if !ok || !tokenPattern.MatchString(client) {
		return
	}
	requested, valid := init["rule_profile"].(map[string]any)
	name, _ := requested["name"].(string)
	source, _ := s.options.Identity["source"].(string)
	digest, profileError := redact.ProfileDigest(name, source)
	profile := map[string]any{"name": name, "digest": digest}
	refusal := func(code string) {
		_ = s.write(connection, map[string]any{"kind": "error", "profile": socketProfile, "connection": client, "code": code}, time.Now().Add(time.Second))
	}
	if !valid || profileError != nil || !reflect.DeepEqual(init["identity"], s.options.Identity) || !reflect.DeepEqual(init["rule_profile"], profile) {
		refusal("rules_mismatch")
		return
	}
	if !s.accepting() {
		refusal("unavailable")
		return
	}
	scope := map[string]any{"domain": s.options.Domain, "epoch": s.options.Epoch}
	if s.write(connection, map[string]any{"kind": "ready", "profile": socketProfile, "connection": client, "generation": s.generation, "identity": s.options.Identity, "rule_profile": profile, "key_scope": scope}, time.Now().Add(time.Second)) != nil {
		return
	}
	for sequence := uint64(1); sequence != 0; sequence++ {
		request, size, e := s.read(connection, requestMaximum)
		if e != nil {
			return
		}
		keep := func() bool {
			defer s.bytes.Add(-size)
			if request["connection"] != client || request["generation"] != s.generation || request["id"] != strconv.FormatUint(sequence, 10) {
				return false
			}
			milliseconds, ok := request["budget_ms"].(json.Number)
			if !ok {
				return false
			}
			budget, e := milliseconds.Int64()
			if e != nil || budget < 1 || budget > 7500 {
				return false
			}
			deadline := time.Now().Add(time.Duration(budget) * time.Millisecond)
			base := map[string]any{"connection": client, "generation": s.generation, "id": request["id"]}
			errorReply := func(code string) bool {
				base["kind"] = "error"
				base["code"] = code
				refusalDeadline := deadline
				// A refusal may describe an expired execution budget. Do not silently
				// turn that known timeout into EOF; clients still enforce their cutoff.
				if code == "deadline" {
					refusalDeadline = time.Now().Add(50 * time.Millisecond)
				}
				_ = s.write(connection, base, refusalDeadline)
				return false
			}
			if s.draining.Load() {
				return errorReply("unavailable")
			}
			if request["kind"] == "health" {
				if !exact(request, "kind", "connection", "generation", "id", "budget_ms") {
					return false
				}
				if !s.accepting() {
					return errorReply("unavailable")
				}
				base["kind"] = "health"
				live := s.liveWorkers()
				base["status"] = "degraded"
				if live == len(s.slots) {
					base["status"] = "ready"
				}
				base["live_workers"] = live
				base["workers"] = len(s.slots)
				base["identity"] = s.options.Identity
				base["rule_profile"] = profile
				base["key_scope"] = scope
				return s.write(connection, base, deadline) == nil
			}
			mode, ok := request["mode"].(string)
			if !ok || (mode != "text" && mode != "value") || request["kind"] != "filter" || !exact(request, "kind", "connection", "generation", "id", "budget_ms", "mode", mode) {
				return false
			}
			if mode == "text" {
				if _, ok := request[mode].(string); !ok {
					return errorReply("unsupported_value")
				}
			}
			job, cancel := context.WithDeadline(context.Background(), deadline)
			defer cancel()
			// Detect a disconnected client without racing a reader for the next frame.
			// Pipelining is forbidden; any incoming byte while a job runs also cancels it.
			_ = connection.SetReadDeadline(deadline)
			watchDone := make(chan struct{})
			var jobFinished atomic.Bool
			go func() {
				var b [1]byte
				_, _ = connection.Read(b[:])
				if !jobFinished.Load() {
					cancel()
				}
				close(watchDone)
			}()
			result, e := s.filter(job, mode, request[mode], name)
			jobFinished.Store(true)
			_ = connection.SetReadDeadline(time.Now())
			<-watchDone
			if e != nil {
				return errorReply(e.Error())
			}
			base["kind"] = "result"
			for _, key := range []string{"result", "hits", "findings", "findings_omitted"} {
				base[key] = result[key]
			}
			if err := s.write(connection, base, deadline); errors.Is(err, wire.ErrTooLarge) {
				return errorReply("response_too_large")
			} else {
				return err == nil
			}
		}()
		if !keep {
			return
		}
	}
}

// Run starts verified subprocesses, then serves the inherited listener until drain.
func Run(ctx context.Context, listener *net.UnixListener, options Options) error {
	if options.Workers < 1 || options.Workers > 32 || len(options.Key) < 16 || len(options.Key) > 65536 || !namePattern.MatchString(options.Domain) || !namePattern.MatchString(options.Epoch) {
		return errors.New("artifact")
	}
	release, releaseOK := options.Identity["release"].(string)
	source, sourceOK := options.Identity["source"].(string)
	corpus, corpusOK := options.Identity["corpus"].(string)
	if !exact(options.Identity, "release", "rules", "source", "corpus") || !releaseOK || !sourceOK || !corpusOK ||
		!regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(release) ||
		!regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(source) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(corpus) ||
		options.Identity["rules"] != redact.RulesVersion || options.ProfileDigest != redact.FullProfileDigest(source) {
		return errors.New("artifact")
	}
	s := &server{options: options, generation: token(), idle: make(chan *workerSlot, options.Workers), queued: make(chan struct{}, 32), connections: make(chan struct{}, 64), peers: make(map[*net.UnixConn]struct{}), spawnGate: make(chan struct{}, 1)}
	if s.generation == "" {
		return errors.New("artifact")
	}
	cold, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	recovery, cancelRecovery := context.WithCancel(ctx)
	var recoveryWG sync.WaitGroup
	var recoveryFailed atomic.Bool
	var stopped sync.Once
	var reapFailed atomic.Bool
	stopWorkers := func() {
		stopped.Do(func() {
			s.draining.Store(true)
			cancelRecovery()
			// Serialize with in-progress starts; no new spawn can commit after this seal.
			s.spawnGate <- struct{}{}
			defer func() { <-s.spawnGate }()
			for _, slot := range s.slots {
				if w := slot.value.Load(); w != nil {
					w.stop()
				}
			}
			reaping := time.NewTimer(time.Second)
			defer reaping.Stop()
			for _, slot := range s.slots {
				if w := slot.value.Load(); w != nil {
					select {
					case <-w.reaped:
					case <-reaping.C:
						reapFailed.Store(true)
						return
					}
				}
			}
		})
	}
	defer stopWorkers()
	for i := 0; i < options.Workers; i++ {
		w, e := startWorker(cold, options.Executable, options.Key, options.Identity)
		slot := new(workerSlot)
		if w != nil {
			slot.value.Store(w)
		}
		s.slots = append(s.slots, slot)
		if e != nil {
			return e
		}
		s.idle <- slot
		digest := sha256.Sum256([]byte("caviar-serve-selftest"))
		witness := "Authorization: Bearer " + hex.EncodeToString(digest[:20])
		result, e := w.filter(cold, "text", witness)
		if e != nil || result["result"] == witness {
			return errors.New("artifact")
		}
		fastWitness := "before " + "lbx1" + "_" + hex.EncodeToString(digest[:20]) + " after"
		result, e = w.filter(cold, "text", fastWitness, "fast-1")
		if e != nil || result["result"] == fastWitness {
			return errors.New("artifact")
		}
	}
	if cold.Err() != nil {
		return errors.New("unavailable")
	}
	for _, slot := range s.slots {
		recoveryWG.Add(1)
		go func(slot *workerSlot) {
			defer recoveryWG.Done()
			if err := s.recoverSlot(recovery, slot); err != nil {
				recoveryFailed.Store(true)
				s.draining.Store(true)
				cancelRecovery()
			}
		}(slot)
	}
	defer func() { cancelRecovery(); recoveryWG.Wait() }()
	if err := Ready(); err != nil {
		return err
	}
	go func() { <-recovery.Done(); s.draining.Store(true); _ = listener.Close() }()
	for {
		connection, e := listener.AcceptUnix()
		if e != nil {
			if recovery.Err() != nil {
				break
			}
			return errors.New("unavailable")
		}
		select {
		case s.connections <- struct{}{}:
		default:
			_ = connection.Close()
			continue
		}
		s.mu.Lock()
		s.peers[connection] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go s.peer(connection)
	}
	drained := make(chan struct{})
	go func() { s.wg.Wait(); close(drained) }()
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
	}
	s.mu.Lock()
	for connection := range s.peers {
		_ = connection.Close()
	}
	s.mu.Unlock()
	stopWorkers()
	if reapFailed.Load() || recoveryFailed.Load() {
		return errors.New("worker_failure")
	}
	return nil
}
