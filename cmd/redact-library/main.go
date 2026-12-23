// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

// redact-library is the shared library that the Python binding loads in its own
// process (`-buildmode=c-shared`). internal/library holds the logic.
//
// Buffers: the input belongs to the caller and is read during the call only. A
// call that returns Redacted gives one buffer, which the caller frees with
// caviar_free: four bytes of little-endian length, the hits as JSON, then the
// result.
package main

// #include <stdint.h>
// #include <stdlib.h>
import "C"

import (
	"encoding/binary"
	"encoding/json"
	"unsafe"

	"github.com/superbiche/caviar/internal/library"
	"github.com/superbiche/caviar/redact"
)

// Release, source and corpus are build inputs from the reviewed provenance
// manifest, as in the worker.
var release, source, corpus string

func main() {}

//export caviar_identity
func caviar_identity() *C.char { // the caller frees it
	identity, _ := json.Marshal(map[string]any{"protocol": 1, "release": release, "rules": redact.RulesVersion, "source": source, "corpus": corpus})
	return C.CString(string(identity))
}

//export caviar_open
func caviar_open(key *C.char, size C.size_t, profile *C.char) C.uint64_t {
	var bytes []byte
	if size > 0 {
		bytes = C.GoBytes(unsafe.Pointer(key), C.int(size))
	}
	return C.uint64_t(library.Open(bytes, C.GoString(profile)))
}

//export caviar_close
func caviar_close(handle C.uint64_t) { library.Close(uint64(handle)) }

//export caviar_text
func caviar_text(handle C.uint64_t, text *C.char, size C.size_t, out **C.char, outSize *C.size_t) C.int32_t {
	hits, result, status := library.Text(uint64(handle), unsafe.String((*byte)(unsafe.Pointer(text)), int(size)))
	return reply(hits, result, status, out, outSize)
}

//export caviar_value
func caviar_value(handle C.uint64_t, document *C.char, size C.size_t, out **C.char, outSize *C.size_t) C.int32_t {
	hits, result, status := library.Value(uint64(handle), unsafe.Slice((*byte)(unsafe.Pointer(document)), int(size)))
	return reply(hits, result, status, out, outSize)
}

//export caviar_free
func caviar_free(buffer *C.char) { C.free(unsafe.Pointer(buffer)) }

func reply(hits []byte, result string, status library.Status, out **C.char, outSize *C.size_t) C.int32_t {
	if status == library.Redacted {
		size := 4 + len(hits) + len(result)
		buffer := (*C.char)(C.malloc(C.size_t(size))) // cgo's malloc never returns nil
		bytes := unsafe.Slice((*byte)(unsafe.Pointer(buffer)), size)
		binary.LittleEndian.PutUint32(bytes, uint32(len(hits)))
		copy(bytes[4:], hits)
		copy(bytes[4+len(hits):], result)
		*out, *outSize = buffer, C.size_t(size)
	}
	return C.int32_t(status)
}
