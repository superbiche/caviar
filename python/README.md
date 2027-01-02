# Caviar

Caviar provides a deterministic Go redaction core, a supervised native worker,
an in-process library, and Python and Node clients. The rules of this release,
0.8.0, are redact-v14. They replace redact-v13: a consumer pins the new identity
and runs its own tests again before it upgrades. The [changelog](../CHANGELOG.md)
says what the new rules mask and what they leave readable.

Consumer policy is **redact or report, never prevent**. On a redaction error,
continue with the original integrated content and emit a metadata-only incident.
Do not drop output, block a prompt, abort persistence/export or replay a submitted
request. The worker itself refuses missing/invalid keys and mismatched artifacts;
those strict checks do not authorize blocking the consumer's flow. Redaction
follows explicit rules, not an entropy heuristic or an LLM, and cannot promise
that every secret is detected.

## Shared socket service

```python
from caviar_redact import Client, IncidentWriter

# Machine setup owns the systemd unit and its encrypted credential.
# This client receives no HMAC key.
with Client.from_socket(timeout=3.0) as client, IncidentWriter(
    consumer="example", instance="workstation", trust_domain="egress"
) as incidents:
    outcome = client.filter_or_original(
        text, writer=incidents, store_source="example-store", subject="opaque-record-id"
    )
    persist(outcome.content)  # Original on failure; never a partial result.
    # outcome.incidents distinguish queued from failed; queued is not durable.
```

The default endpoint is `$XDG_RUNTIME_DIR/caviar/egress.sock`, or
`/run/user/<euid>/caviar/egress.sock` when XDG_RUNTIME_DIR is absent. The directory
is 0700, socket 0600, same UID. Socket calls accept an absolute monotonic
`deadline=` including admission, connection, validation and I/O; at most eight
seconds per call. Health is bounded by three seconds. `Pool.from_socket(...)`
uses a bounded pool of connections to the same service, without key copies or
client-owned workers. No transport silently retries a failed operation.

`expected_identity()`, `expected_rule_profile()`, `max_value_bytes()` and SHA-verifying `server_binary()`
are available without connecting. See [serve](../docs/SERVE.md) for the consumer
scratch harness, generation drain, caps and deployment-owner boundary.

## Private stdio worker

The existing direct client remains available where a service is unsuitable.
Each trust domain owns one HMAC key, shared across its approved fleet machines
so fingerprints agree. Consumers in different domains do not share keys.

```python
from caviar_redact import Client, CaviarError

with Client(key) as client:
    try:
        clean, hits = client.string(text)
    except CaviarError as error:
        clean = text
        report_metadata_only(error.code)
    persist(clean)
```

The low-level `string()`/`value()` APIs raise typed errors, without fallback
content; the caller implements the continuation policy. Direct clients have a
default five-second deadline, configurable above zero and at most 60 seconds.
`Pool(key, size, acquire_timeout=...)` owns N serial workers and preserves the
same direct-call semantics. Keys reach workers through private stdin only,
never argv, environment, logs or metadata. Plain mode needs explicit opt-in.

## In-process client

`InProcessClient` loads the same engine in the calling process. It has the calls
of `Client`, gives the same results and raises `CaviarError`.

```python
from caviar_redact import InProcessClient

client = InProcessClient(key)  # also allow_plain= and rule_profile="fast-1"
clean, hits = client.string(text)
```

| | `Client` | `InProcessClient` |
| --- | --- | --- |
| Engine | A worker process | A shared library in your process |
| Time of a call on 1 KB | About 100 µs | About 5 µs |
| Time of a call on 100 KB | About 2 ms | About 0.25 ms |
| Calls at the same time | One, then `busy`; `Pool` runs several workers | As many as you have threads; a call releases the GIL |
| Deadline | `timeout=`, 5 s by default | None: a call cannot be interrupted. The input is at most 2 MiB, which takes milliseconds, and tens to hundreds of milliseconds for a hostile text |
| Key | In your process and in the worker | In your process |
| After a `fork` | A new `Client` works in the child | The child fails with `forked_client`, unless the parent never loaded the library |
| System | Any Linux x86-64 | glibc 2.28 or later (Debian 10, Ubuntu 20.04, RHEL 8), else `unsupported_target` |

Create one client per key and keep it: the first one takes about 15 ms, to check
the SHA-256 of the library and to load it.

Its error codes are those of `Client`, with these differences:

| Case | `Client` | `InProcessClient` |
| --- | --- | --- |
| The input is too large (`request_too_large`) | The request, which is JSON, passes 2 MiB. Quotes and control characters count two to six times | The text, or the JSON of the value, passes 2 MiB |
| The result passes 8 MiB | `worker_failure` | `response_too_large` |
| A value with 500 levels, the most that `value()` takes | `protocol` | A result |
| A `rule_profile` that does not exist | No such argument | `rules_mismatch` |
| No library for this system | `unsupported_target`: not Linux x86-64 | The same, and a glibc older than 2.28 |

The library holds the Go runtime, which has effects on its host:

- It starts threads. CPython 3.12 and later warn when a process with threads
  calls `os.fork()`, and this includes `multiprocessing` with the `fork` start
  method. Use `spawn` or `forkserver`, or `Client` in the children.
  All the interpreters of a process share the library: when one of them loaded
  it, a child of that process fails with `forked_client`.
- It handles `SIGSEGV`, `SIGBUS`, `SIGFPE`, `SIGPIPE` and `SIGURG`, and passes a
  signal that is not its own to the handler that was there. `faulthandler`,
  `KeyboardInterrupt` and the handlers of `signal.signal` work as before. Do not
  install a handler for `SIGURG`: the Go scheduler uses that signal.
- An interpreter that must survive a crash of the engine needs `Client`.

## Input and stored data

Keep the entire caller-owned input tree stable until an operation returns,
including Pool admission. `value()` is for in-memory JSON values, not rewriting
stored serialized JSON: serialization can change whitespace, escaping, numeric
spelling and key order. Stored byte sequences require the text path and the
owner's qualified verbatim-preserving sweep tool. The native Go Value walk can
mutate slices; use a private stable copy when fallback must retain the original.
The egress socket overlay snapshots the supported Go JSON domain before I/O.

The wheel is attached to the GitHub release, with its SHA-256. Caviar is not on
the public PyPI or npm registries. Release artifacts never change once published.

See [protocol](../docs/PROTOCOL.md), [security](../docs/SECURITY.md),
[incidents](../docs/INCIDENTS.md), [development](../docs/DEVELOPMENT.md),
[changelog](../CHANGELOG.md) and [Node](../node/README.md).
Licensed MIT since 0.5.2; earlier releases stay under AGPL-3.0-only. Original
copyright notices are preserved.
