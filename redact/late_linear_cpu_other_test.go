// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

//go:build !linux

package redact

func bestCPUMs(n int, fn func()) float64 {
	return bestMs(n, fn)
}
