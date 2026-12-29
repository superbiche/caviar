// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

//go:build linux

package redact

import (
	"runtime"
	"syscall"
)

func threadCPUUsec() (int64, bool) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_THREAD, &ru); err != nil {
		return 0, false
	}
	return ru.Utime.Sec*1_000_000 + ru.Utime.Usec + ru.Stime.Sec*1_000_000 + ru.Stime.Usec, true
}

// bestCPUMs is the lowest thread CPU time in milliseconds across n calls after
// a warm-up, so host scheduler load cannot flake the bound.
func bestCPUMs(n int, fn func()) float64 {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	fn()
	best := -1.0
	for i := 0; i < n; i++ {
		before, ok1 := threadCPUUsec()
		if !ok1 {
			return bestMs(n, fn)
		}
		fn()
		after, ok2 := threadCPUUsec()
		if !ok2 {
			return bestMs(n, fn)
		}
		ms := float64(after-before) / 1000
		if best < 0 || ms < best {
			best = ms
		}
	}
	return best
}
