# Worker protocol

Profile 1 uses an eight-byte unsigned big-endian frame length followed by strict
UTF-8 JSON. Empty and oversized frames, duplicate object keys, invalid Unicode,
nonfinite numbers and trailing data refuse. Fields are exact. Stdout contains
frames only; the worker emits no diagnostics or caller data.

| Frame | Exact fields |
|---|---|
| init | `kind:"init"`, `generation` (32-character string), `protocol:1`, `plain` (boolean), `key` (canonical Base64 or null) |
| ready | `kind:"ready"`, `generation`, `protocol:1`, `release`, `rules`, `source`, `corpus` |
| text request | `kind:"redact"`, `generation`, `id`, `mode:"text"`, `text` |
| value request | `kind:"redact"`, `generation`, `id`, `mode:"value"`, `value` |
| success | `kind:"result"`, `generation`, `id`, `result`, `hits` |
| core failure | `kind:"result"`, `generation`, `id`, `error:"core_failure"` |

The client generates the generation token and verifies every ready identity
field against its packaged manifest. Request IDs are consecutive decimal strings
starting at `"1"`. Results carry the same generation and ID. Hits are unique
rule/count objects with positive integer counts. Structured values preserve JSON
types and arbitrary-precision integers. Unsupported representations refuse.

Each caller manages its trust domain's key; approved fleet machines in the same domain share that key. Initialization sends key bytes through private stdin,
never argv, environment, diagnostics or metadata. Keyed mode requires 16–65,536
bytes. Plain mode requires explicit client opt-in and a null wire key.

Requests are capped at 2 MiB of JSON payload, replies at 8 MiB. The client has a
default five-second encompassing deadline, configurable above zero and at most
60 seconds. The deadline includes validation, initialization, framing, I/O and
response checks. One client admits one call at a time; concurrency refuses
`busy`. Use separate clients for separate trust domains and reload keys by
creating a new client.

A `Pool` of N clients admits up to N concurrent calls. Each client keeps one
worker process and one trust-domain key copy, so a stuck call is killed at its
own deadline by its own client without affecting the other workers. Admission
waits at most `acquire_timeout` for an idle client, then refuses `busy`; the
client deadline starts at admission, so the worst case is `acquire_timeout +
timeout`. A failed call returns its client to the pool and is never replayed on
another worker. `close()` is terminal and idempotent: it never waits for
in-flight calls, closes every client, releases admission waiters with `closed`,
and later calls raise `closed`. In a forked child, calls refuse
`forked_client`, and `close()` disposes of only that process's pipe copies
without blocking on inherited state or touching the parent's workers. The
input-immutability rule applies per call. The pool adds
`invalid_size` and `invalid_acquire_timeout` to the stable codes.

Malformed replies, wrong identity, worker death, core errors and timeouts raise
`CaviarError` with a stable code and no fallback content. A broken generation is
killed and reaped; a later call may create a fresh worker. Failed requests are
never automatically replayed. `close()` is terminal. A client inherited across
fork refuses. Consumers preserve original content and emit a metadata-only incident on failure; they never block persistence/export or silently retry.

For `value()`, the caller must keep the entire input tree unchanged until the
call returns. The client serializes its own calls but does not lock caller-owned
objects. Concurrent mutation can invalidate type validation, request-size and
memory bounds; callers must synchronize access or pass a stable private copy.

Domain validation bounds both JSON representation and aggregate expansion.
Removing it can invalidate request-size and memory bounds as well as value
validation; mutation probes must remain memory-capped and externally reaped.


## Socket profile egress-socket-1 (0.4.2, unreleased)

The Unix stream reuses the 8-byte big-endian frame and strict JSON domain.
All field sets are exact. One connection permits one in-flight operation,
no pipelining and no automatic replay. Clients never send keys over the socket.

Identity is `{release,rules,source,corpus}`; `rule_profile` is `{name,digest}`;
`key_scope` is `{domain,epoch}` (non-secret names). The full-1 digest is SHA-256
of the canonical ordered descriptor in RULE-PROFILES.json. It includes the
structured secret-object rule and full core source identity, so a rule/source
change cannot reuse a profile digest. Key epoch and activation generation are
excluded. Both full-1 and fast-1 are qualified together in each candidate (0.4.2, 0.5.0, 0.5.1, then 0.5.2);
publication requires both-profile qualification and independent review closure.
fast-1 selects the 20 ordered vendor-shaped rules (15 from redact-v7, 5 added
by redact-v8) plus the existing env-secret-assignment row named in
RULE-PROFILES.json (21 total). Assignment floors, placeholders, code-reference
keeps and the v8 path-value exemption match full-1. It never enables generic structural receivers in value mode.
A connection selects one exact profile at init; it cannot change that selection
mid-connection. Unknown, missing or mismatched profile digests refuse as
rules_mismatch. Legacy direct APIs retain full-1 defaults.

| Frame | Exact fields |
|---|---|
| init | `kind:"init"`, `profile:"egress-socket-1"`, `connection` (32 lowercase hex), `identity`, `rule_profile` |
| ready | `kind:"ready"`, `profile`, `connection`, `generation` (32 lowercase hex), `identity`, `rule_profile`, `key_scope` |
| init refusal | `kind:"error"`, `profile`, `connection`, `code` |
| filter | `kind:"filter"`, `connection`, `generation`, `id`, `budget_ms`, `mode:"text"/"value"`, `text`/`value` |
| result | `kind:"result"`, `connection`, `generation`, `id`, `result`, `hits`, `findings`, `findings_omitted` |
| health | `kind:"health"`, `connection`, `generation`, `id`, `budget_ms` |
| health result | `kind:"health"`, `connection`, `generation`, `id`, `status:"ready"/"degraded"`, `live_workers`, `workers`, `identity`, `rule_profile`, `key_scope` |
| operation refusal | `kind:"error"`, `connection`, `generation`, `id`, `code` |

Health counts configured workers (1..32) and live children (0..workers), including
busy live children. Status is ready exactly when all configured children are
live, degraded otherwise. Init is independent of child liveness. The three
binding health APIs retain their Identity success return for nonzero liveness;
zero live workers raises unavailable, so a consumer probe detects total loss.
Counts are a momentary sample, not an idle-capacity reservation. Recovery exits
the service with worker_failure after five consecutive failed starts; deployment
supervision owns restart/rate limiting. No submitted filter is replayed.

IDs are consecutive positive decimal strings of at most 20 digits. The client
clips its encompassing deadline to 8 s (health 3 s), sends remaining integer
budget_ms in 1..7500, and checks completion against its own monotonic clock.
Python uses time.monotonic() seconds, Node performance.now() milliseconds, Go
context deadlines. Pool acquisition consumes that same budget and permits at
most 32 waiters for at most 250 ms. Blocking caller JavaScript can delay timers;
an expired result is still refused, never accepted as timely.

The service caps filter frames at 2 MiB, results at 8 MiB, control frames at
16 KiB, connections at 64, waiting filters at 32, aggregate partial/queued/input
frame bytes at 16 MiB, and reply allowance at 8 MiB per executing worker.
Worker count defaults to 2, configurable 1..32 by the unit. Queue wait is at
most 250 ms; execution plus replacement at most 5 s within the request budget.
Cold verified ready must complete within 2 s. A client close does not stop the
service; post-submission cancellation kills/reaps its worker before replacement.

Hits have unique rule names and positive integer counts. Each finding is
`{rule,fingerprint,count}` with full `hmac-sha256:v1:` plus 64 lowercase hex.
Findings contain only actually applied edits, not overlapping discarded matches;
the bounded metadata is at most 64 KiB. Omitted finding counts are explicit.
The sum of finding counts plus findings_omitted equals total applied hits.
Existing display marker bytes remain unchanged.

Closed remote errors are key_missing, key_invalid, unavailable, artifact,
rules_mismatch, busy, deadline, worker_failure, core_failure, protocol,
request_too_large, response_too_large and unsupported_value. Unknown remote
codes become protocol. Local validation/lifecycle adds closed, invalid_timeout,
invalid_deadline, invalid_socket_path, forked_client (Python), invalid_size and
invalid_acquire_timeout. Identity disagreement is rules_mismatch, not identity.
Missing/decrypt-failed credentials before ExecStart can only appear as
unavailable; never infer key_missing from EOF. busy/unavailable pre-admission
are refusals; post-submission disconnect is worker_failure, timeout deadline.
Consumer continuation applies to all codes; none authorizes replay.

Private supervised pipes use protocol 2, keyed only, with a private request
allowance of 4 MiB + 1 KiB. The public socket and direct protocol-1 request caps
remain 2 MiB. This headroom covers canonical envelope re-encoding, including
U+2028/U+2029 expansion. Every native frame encoder disables HTML escaping.
Local private-frame overflow is request_too_large before writing or advancing a
sequence, without stopping a healthy worker; an oversized socket reply is
response_too_large. The rest of protocol 2 is identical to
profile 1; ready.protocol is 2 and successful results add findings and
findings_omitted. Protocol 1 retains its message schema and caps for existing direct clients.
Native JSON frames preserve HTML characters without escape inflation; logical
string values are unchanged.
A deadline refusal gets at most 50 ms to describe an expired execution budget;
it cannot extend processing or the client's encompassing cutoff. Successful
results are never written after that execution deadline.
No public client may request a plain socket generation or change a worker path,
credential, profile table, limit or service configuration through a request.
