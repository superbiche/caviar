// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

// Package library is the engine behind the C entry points of
// cmd/redact-library: handles, limits and stable statuses, without cgo.
package library

import (
	"bytes"
	"encoding/json"
	"sync"

	"github.com/superbiche/caviar/internal/wire"
	"github.com/superbiche/caviar/redact"
)

// Status is the outcome of a call. The Python binding maps it to an error code.
type Status int32

const (
	Unchanged   Status = 0 // nothing was redacted: the reply is empty
	Redacted    Status = 1
	CoreFailure Status = 2 // the engine refused the input, or panicked
	TooLarge    Status = 3 // the reply is over ReplyMaximum
	Invalid     Status = 4 // no such handle, or an input that is not strict JSON
)

// ReplyMaximum bounds a reply, as the frames of the worker do.
const ReplyMaximum = 8 << 20

var (
	mu   sync.RWMutex
	open = map[uint64]*redact.Redactor{}
	last uint64
)

// Open makes a redactor for a key (none for plain markers) and a rule profile.
// It returns 0 for a key or a profile the engine refuses.
func Open(key []byte, profile string) (handle uint64) {
	defer func() {
		if recover() != nil {
			handle = 0
		}
	}()
	r, err := redact.NewProfile(key, profile)
	if err != nil {
		return 0
	}
	mu.Lock()
	defer mu.Unlock()
	last++
	open[last] = r
	return last
}

// Close forgets a handle. A call that runs on it ends normally.
func Close(handle uint64) {
	mu.Lock()
	defer mu.Unlock()
	delete(open, handle)
}

func redactor(handle uint64) *redact.Redactor {
	mu.RLock()
	defer mu.RUnlock()
	return open[handle]
}

// Text redacts a text. The result can share the memory of the input.
func Text(handle uint64, text string) (hits []byte, result string, status Status) {
	defer refusePanic(&hits, &result, &status)
	r := redactor(handle)
	if r == nil {
		return nil, "", Invalid
	}
	out, found, err := r.String(text)
	return reply(out, found, err)
}

// Value redacts a value given as strict JSON, and returns JSON.
func Value(handle uint64, document []byte) (hits []byte, result string, status Status) {
	defer refusePanic(&hits, &result, &status)
	r := redactor(handle)
	if r == nil {
		return nil, "", Invalid
	}
	value, err := wire.Decode(document)
	if err != nil {
		return nil, "", Invalid
	}
	out, found, err := r.Value(value)
	if err != nil || len(found) == 0 {
		return reply("", found, err)
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(out); err != nil {
		return nil, "", CoreFailure
	}
	return reply(string(bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))), found, nil)
}

func reply(result string, found []redact.Hit, err error) ([]byte, string, Status) {
	if err != nil {
		return nil, "", CoreFailure
	}
	if len(found) == 0 {
		return nil, "", Unchanged
	}
	hits, err := json.Marshal(found)
	if err != nil {
		return nil, "", CoreFailure
	}
	if len(hits)+len(result) > ReplyMaximum {
		return nil, "", TooLarge
	}
	return hits, result, Redacted
}

// refusePanic turns a panic into a refusal: the host process goes on, and no
// part of the input leaves in a stack trace.
func refusePanic(hits *[]byte, result *string, status *Status) {
	if recover() != nil {
		*hits, *result, *status = nil, "", CoreFailure
	}
}
