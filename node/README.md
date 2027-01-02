# Caviar for Node and TypeScript

The `@superbiche-private/caviar` 0.8.0 package supports Node >=24 on Linux/x64,
with Node 26.13.1 as the qualification target. It embeds exactly the static worker and manifest
from the Python 0.8.0 wheel, uses no runtime npm dependencies, and
implements the same [framed protocol](../docs/PROTOCOL.md). No rule port or
fallback redactor is included. The package is not on the public npm registry.

```ts
import { Client, Pool, CaviarError } from '@superbiche-private/caviar';
// The consumer supplies its trust-domain key; approved machines in that domain share it.
const client = new Client(key, { timeout: 5 });
try {
  const [result, hits] = await client.string(text);
  // Low-level errors must preserve original content and emit a metadata-only incident.
} finally {
  await client.close();
}
const pool = new Pool(key, 2, { acquireTimeout: 0.25, timeout: 5 });
try { const [result, hits] = await pool.value(stableJson); }
finally { await pool.close(); }
```

`key` is Uint8Array (Buffer accepted), 16–65,536 bytes, privately copied.
Plain mode requires `new Client(null, {allowPlain: true})` (same Pool option).
Timeouts are seconds: request timeout >0 and <=60, default 5; acquisition
0..60; Pool size integer 1..32. Client overlap refuses `busy`; a Pool admits up
to its size and then waits at most acquireTimeout. The request deadline starts
at admission. Failure is never replayed on another worker. Error objects expose
only a stable `CaviarError.code`, never caller content, keys or stderr.

Close is terminal and immediately kills owned workers and releases waiters;
its Promise resolves after child reaping, without waiting for an in-flight
request lock. A failed generation is killed and reaped before reuse. The next
call may start a fresh worker. Idle child/stdio handles are unref'd so an unclosed Client permits natural process
exit; normal exit kills owned workers. Active calls and reaping keep the loop alive. SIGKILL
of the host cannot run JavaScript cleanup and is not covered by that guarantee.
Node child_process.fork starts a fresh runtime, not a heap copy like POSIX fork;
Client objects are not transferable across process or worker-thread boundaries.

Requests are capped at 2 MiB JSON, responses at 8 MiB. Domain validation caps
aggregate expansion and depth 500. `value` accepts JSON primitives, dense
arrays and plain data objects. Use BigInt for integers outside the safe Number
range; unsafe integer Numbers, NaN/infinities, getters, proxies, custom objects,
cycles, malformed Unicode and unsupported types refuse. Results use Number for
safe integers and BigInt for larger integer tokens. Do not JSON.stringify a
BigInt result without your own lossless serialization policy. Client input is
snapshotted before the first asynchronous yield. Pool snapshots after admission;
callers must keep input unchanged until the operation returns, including while
waiting for admission (the protocol's caller-value stability precondition).
Getters/toJSON are never run.

The encompassing monotonic deadline covers validation, artifact verification,
initialization, serialization, pipe I/O and response checks. Expiry kills the
worker with SIGKILL. Node timer scheduling depends on the event loop: blocking
caller JavaScript can delay the kill callback; it cannot make an expired result
succeed, because completion checks the monotonic deadline. Keep the event loop
responsive. Pool acquisition has the same scheduling limitation. Earlier Node
versions and other OS/architectures are unqualified.

The package verifies worker type, size, SHA256, identity and every ready field
before redacting; no configurable executable or environment key delivery exists.
Keep the installed package and its parent directories trusted and immutable;
hash verification does not defend against a concurrent local filesystem writer.

License: MIT. Go runtime notices are included in the artifact.
`src/index.ts` ships as readable source, not as a
runtime dependency. `decodeJson` is a declared @internal protocol tooling hook;
consumer APIs are Client, Pool and CaviarError.

`workerRelease` in the package metadata names the release of the bundled worker,
0.8.0. The worker states the same identity when it starts, and the client refuses
another one.

If you pin this identity, or the SHA-256 of the package or of its worker, in your
own configuration, pin it again at **every** upgrade, including releases that
change no rule: the identity covers the version and the engine source, and the
hashes change with it. A release that does change the rules says so in the
[changelog](../CHANGELOG.md); run your own tests against it before you upgrade.

## Keyless socket API

`Client.fromSocket(path?, {timeout: 8})` and `Pool.fromSocket(path?, size,
{acquireTimeout: .25, timeout: 8})` connect to the same-UID service. Neither owns
workers or receives a key. `string`, `value` and `health` take `{deadline}` as
an absolute performance.now() timestamp in milliseconds. Pool acquisition and
handshake consume that cutoff; health is capped at 3 s, other calls at 8 s.
Idle sockets are unref'd; active calls keep the event loop alive. close() only
disconnects this client, never the service. No request is replayed.

`await client.filterOrOriginal(input, {writer, storeSource, subject, deadline})`
returns `{content,status,hits,error,incidents}`. An error returns the exact original
object, with status unprocessed, and attempts a metadata-only incident. It does
not block consumer flow. `IncidentWriter` writes keyless local CloudEvents even
when the service is down; its queued receipt is not durability or acknowledgement.
Configure metadata with names/opaque IDs only, never payloads or excerpts.

`expectedIdentity()`, `serverBinary()` and `maxValueBytes()` expose the packaged
identity, hash-verified harness executable and envelope-adjusted JSON size.
Socket endpoint ancestry is checked for symlinks and private same-UID modes;
the service verifies SO_PEERCRED. Standard Node net has no public SO_PEERCRED
client API; Node relies on that private owned endpoint (same-UID compromise is
the declared residual). Python and Go additionally verify the server peer UID.
This source API/local tarball is not an npm publication or consumer adoption.
