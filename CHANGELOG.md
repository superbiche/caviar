# Changelog

## 0.4.2 (unreleased)

- Add a socket-activated, supervised native service and keyless Python/Node/Go clients.
- Continue original consumer content on failure and emit metadata-only CloudEvents locally.
- Bind full-1 profile identity and full HMAC observations to actually applied redactions.
- Harden existing key-file loading and fixture Git-index isolation at their next-core-touch trigger.

## Unreleased

- Add the private Node/TypeScript Client and bounded Pool over the existing native worker, with installed corpus/P4/differential qualification.
- Permit natural host exit with idle workers; match Python artifact errors before spawn, clarify Pool input stability and declare the internal protocol decoder.

## 0.4.0

- Add `Pool`, a bounded pool of N serial workers for concurrent calls. Each
  client keeps its own worker process and trust-domain key copy; admission
  waits at most `acquire_timeout` before refusing `busy`. `close()` is terminal
  and idempotent. Adds `invalid_size` and `invalid_acquire_timeout` codes.

## 0.3.1

- Qualify the installed Python binding on CPython 3.12, 3.13 and 3.14.
- Keep the canonical public-reference oracle on CPython 3.14 for each target.
- Preserve the redact-v7 core, protocol, key custody and fail-closed semantics.

## 0.3.0

- First public module identity: `github.com/superbiche/caviar`.
- Port redact-v7: code-cased bare assignment decisions, command-bounded,
  case-sensitive mysql `-p` scanning, and shallower-quote stops for P1 values.
- Ship synthetic corpus and Python oracle as keyless lossless fixtures, with
  published decoded hashes and offline materialization into ignored `tmp/`.
- Retain the serial fail-closed worker and Python client, with caller-owned keys.
