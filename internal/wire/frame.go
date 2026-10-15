// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Michel Tomas
package wire

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
)

var ErrTooLarge = errors.New("frame too large")

// WorkerRequestMaximum is private protocol-2 headroom for canonical JSON
// re-encoding (including U+2028/U+2029) and its supervisor-owned envelope.
const WorkerRequestMaximum = (4 << 20) + 1024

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

func Frame(value map[string]any, maximum int) ([]byte, error) {
	var buffer bytes.Buffer
	buffer.Write(make([]byte, 8))
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(value) != nil {
		return nil, ErrInvalid
	}
	frame := buffer.Bytes()
	frame = frame[:len(frame)-1] // Encoder's delimiter is not part of the body.
	if len(frame)-8 > maximum {
		return nil, ErrTooLarge
	}
	binary.BigEndian.PutUint64(frame[:8], uint64(len(frame)-8))
	return frame, nil
}

func WriteFrame(w io.Writer, value map[string]any, maximum int) error {
	frame, err := Frame(value, maximum)
	if err != nil {
		return err
	}
	for len(frame) > 0 {
		n, err := w.Write(frame)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}
