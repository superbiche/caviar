// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Michel Tomas

// The process that loaded the library. A forked child has the memory of its
// parent and none of the threads of the Go runtime: a call into Go can wait
// there for ever. This check stays out of Go.
#include <stdint.h>
#include <unistd.h>

static pid_t loader;

__attribute__((constructor)) static void remember_loader(void) { loader = getpid(); }

int32_t caviar_forked(void) { return getpid() != loader; }
