// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package wire

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
)

var ErrTooLarge = errors.New("frame too large")

// ReadFrame shares the worker's exact framed representation with socket peers.
func ReadFrame(r io.Reader, maximum uint64) (map[string]any, error) {
	var header [8]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint64(header[:])
	if size == 0 {
		return nil, ErrInvalid
	}
	if size > maximum {
		return nil, ErrTooLarge
	}
	body := make([]byte, int(size))
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	value, err := Decode(body)
	if err != nil {
		return nil, err
	}
	result, ok := value.(map[string]any)
	if !ok {
		return nil, ErrInvalid
	}
	return result, nil
}

func WriteFrame(w io.Writer, value map[string]any, maximum int) error {
	body, err := json.Marshal(value)
	if err != nil {
		return ErrInvalid
	}
	if len(body) > maximum {
		return ErrTooLarge
	}
	var header [8]byte
	binary.BigEndian.PutUint64(header[:], uint64(len(body)))
	for _, part := range [][]byte{header[:], body} {
		for len(part) > 0 {
			n, e := w.Write(part)
			if e != nil {
				return e
			}
			if n == 0 {
				return io.ErrShortWrite
			}
			part = part[n:]
		}
	}
	return nil
}
