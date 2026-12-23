# Caviar

Caviar provides a deterministic Go redaction core, a supervised native worker,
and Python and Node clients. The current engine is redact-v8, in release 0.5.2
(wheel, worker and npm); the 0.4.2 line carried redact-v7. A rule identity
change requires every consumer to re-pin and requalify. 0.5.2 is 0.5.1 under the
MIT license, with the same rules and outputs. 0.5.1 replaced 0.5.0,
whose `github-stateless-token` scan takes superlinear time on a run of `ghs_`
starts (see the changelog).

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
are available without connecting. See [serve](docs/SERVE.md) for the consumer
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

Keep the entire caller-owned input tree stable until an operation returns,
including Pool admission. `value()` is for in-memory JSON values, not rewriting
stored serialized JSON: serialization can change whitespace, escaping, numeric
spelling and key order. Stored byte sequences require the text path and the
owner's qualified verbatim-preserving sweep tool. The native Go Value walk can
mutate slices; use a private stable copy when fallback must retain the original.
The egress socket overlay snapshots the supported Go JSON domain before I/O.

0.5.2 delivery is the Forgejo superbiche-packages PyPI index, exact wheel version
plus independently checked SHA-256; installation follows the consumer's package
policy. No public PyPI or npm release is authorized for this slice. Historical
GitHub/Forgejo release artifacts remain immutable.

See [protocol](docs/PROTOCOL.md), [security](docs/SECURITY.md),
[incidents](docs/INCIDENTS.md), [development](docs/DEVELOPMENT.md),
[changelog](CHANGELOG.md) and [Node](node/README.md).
Licensed MIT since 0.5.2; earlier releases stay under AGPL-3.0-only. Original
copyright notices are preserved.
