# Socket service and consumer test harness

Status: 0.4.2 source preparation, not yet reviewed or published. M1 API and M2
runtime share one immutable candidate; no prerelease wheel or independently
changing daemon identity. Liaison may develop read-only against named unreleased API/harness files and
a scratch-built verified worker, each bound by recorded SHA256 hashes, then
reruns acceptance on the published wheel.
0.4.2 is M1/M2: serve, both profiles, policy, incident clients and the spool.
0.4.3 is the separately qualified registry/runner/forwarder and pass-2 helper;
none is implied as implemented or deployed by this service API.

The same candidate includes full-1 and fast-1. Select fast explicitly with
`Client.from_socket(path, rule_profile="fast-1")` in Python,
`Client.fromSocket(path, {ruleProfile: 'fast-1'})` in Node, or
`egress.NewProfileClient(path, timeout, "fast-1")` in Go. Existing/default
constructors select full-1. Profiles are immutable per connection; incident
metadata carries the actual selected name and digest. fast-1 retains the existing
assignment rule in addition to the vendor-shaped subset; it recognizes specified
secret-name families, not arbitrary NAME=value. Its assignment behaviour,
including the v8 retune of path-valued directory/file names, is inherited from full-1. It still omits headers, JSON receivers,
URLs, PEM and JWT.
A missing fast hit never establishes full-profile cleanliness. Qualification
and release remain pending; these are source APIs, not a published promise.

## Deployment owner boundary

Machine-setup installs the verified binary outside any consumer uv environment:
`%h/.local/lib/caviar/releases/0.4.2/<worker-sha256>/caviar-redact-worker`, with its reviewed
manifest. The user service ExecStart runs that absolute versioned path with
`serve --workers=2 --domain=egress --key-epoch=<non-secret-revision>`.
Machine-setup owns the actual unit install and credential enrolment. No command
in this repository installs or mutates a workstation unit, live key or harness.

The socket unit owns `%t/caviar/egress.sock`, DirectoryMode=0700,
SocketMode=0600, FileDescriptorName=caviar-egress. The service accepts exactly
that one inherited named Unix listener; there is no fallback bind. It checks
SO_PEERCRED before parsing frames. The service is Type=notify, KillMode=mixed,
TimeoutStopSec=6s. It notifies READY only after verified keyed worker init and
a synthetic self-test. The verified accepting supervisor remains ready while
background slot recovery replaces dead children; a live child is not an init
precondition. Health reports live_workers/workers, ready or degraded, and the
bindings refuse unavailable at zero live children. Recovery is serialized, reaps before replacing, and backs
off from 25 ms to 1 s for failed starts or repeated short-lived children.
Admission selects any live idle sibling, or waits inside its existing 250 ms
budget for recovery (busy on expiry); no submitted filter is replayed. Five
consecutive failed starts terminate the generation through the existing drain
and reap path with worker_failure, allowing systemd to restart it. A live busy
child still counts as live; health is not an idle-capacity reservation.
Cold ready within 2 s is a hard acceptance gate, with
loaded-host burst evidence required. It also starts without NOTIFY_SOCKET in
the consumer harness.

Key delivery is only LoadCredentialEncrypted with credential ID
LIAISON_EGRESS_REDACT_KEY. CREDENTIALS_DIRECTORY contains the path, not the key.
The file is regular, private, same UID, no symlink/FIFO; ASCII whitespace is
trimmed only at both ends, empty is key_missing, otherwise even ASCII hex for
16..65,536 decoded bytes or key_invalid. Service startup diagnostics contain a fixed refusal code only, no credential
path, value, request or exception repr. A pre-start systemd credential failure
appears to clients as unavailable; they never guess its cause from EOF.
There is no env/argv key, key creation,
plain fallback or key reuse across domains. Private subprocess initialization
uses the inherited supervisor's key through a new private pipe; worker
GOMAXPROCS=1 is the only child environment entry.

A generation is random per activation, immutable key/profile/artifact identity.
Rotation/release update drains then replaces, never concurrent generations or
hot key reload. Shutdown stops admission, gives existing calls at most 5 s,
closes connections and kills/reaps children within the stop budget. Service
upgrade and wheel upgrade are separate atomic owner steps; skew produces
rules_mismatch and continuation plus incident, never stale processing. expected_rule_profile() exposes the packaged profile digest without a service.
Verdict caches bind identity/profile, not generation or key epoch: restart does not
invalidate verdicts. Consumers must not mix old keyed marker bytes into a new
fingerprint inventory by treating a verdict cache as a redacted-output cache.

## Scratch consumer harness

From a qualified source checkout (select its Python binding path as documented
in DEVELOPMENT.md), or with the exact wheel installed, `server_binary()`
verifies the packaged executable against its manifest. `caviar_redact.testing` (shipped in the wheel)
provides ServeHarness: a throwaway private directory, synthetic random key file,
systemd-socket-activate inherited listener, no NOTIFY_SOCKET, external process
group cleanup. No production key is read and no key is printed. It uses a short
/tmp socket path because Linux sockaddr_un is bounded even when the checkout's
temporary directory is long. A caller-selected scratch root must also fit.

The launcher gives the service only PATH, LANG and the synthetic credential
path; activation variables are supplied by systemd-socket-activate. That tool
creates a 0644 endpoint on the qualified host despite umask; the harness checks
its own socket type/UID, then chmods its own endpoint to 0600 before connecting.
The production socket unit instead declares SocketMode=0600 directly.

```python
from caviar_redact import Client, server_binary
from caviar_redact.testing import ServeHarness

with ServeHarness(binary=server_binary()) as harness:
    with Client.from_socket(harness.socket_path, timeout=3) as client:
        identity = client.health()
        output, hits = client.string("ordinary synthetic sentence")
```

A copied harness executable must be independently hash verified by its caller;
the default binary comes from server_binary(). Harness launch is testing only,
not an install route. All probes spawning Go run in a memory-limited scope with
external wall-clock timeout and child reaping. Do not apply RLIMIT_AS to Go.

## Acceptance surfaces

The consumer watchdog is 5 s (kill at 7 s), not the harness's 10 s timeout.
Liaison's health probe has 3 s; a chain of calls shares one absolute cutoff.
Qualification must cover cold ready <=2 s, full public corpus parity and P4,
identity skew, credential refusals, cap/queue bursts, post-submission reply loss
without replay, cancellation/replacement, generation drain, no orphan children,
and metadata-only incidents while the daemon is down. Source unit tests are
not installed qualification. Review and artifact hashes bind final acceptance.

## Native Go overlay

The Linux Go overlay is package github.com/superbiche/caviar/egress. It accepts
no key and never starts a process. NewClient(path, timeout) creates one serial
connection; String/Value/Health take the caller's context, clipped by the client
maximum. ExpectedIdentity and ExpectedRuleProfile return immutable-by-copy
values. MaxValueBytes is conservative envelope headroom. FilterOrOriginal
returns content/status/hits/error/incident receipts; errors retain the exact
original object. Configure an explicit metadata Writer and close it; short-lived
programs using the optional default writer should defer CloseIncidents().
Supported values are built-in JSON primitives, json.Number, []any and
map[string]any, not arbitrary structs or MarshalJSON callbacks. Keep input and
metadata stable until the call returns. This source module is not a new public
Go tag; the 0.4.2 publication authority is the Forgejo wheel only.

## Consumer-facing changes since interface draft 4

Consumers that acknowledged the draft-4 interface should re-check these three
points before adopting 0.4.2:

1. Incident `context` is narrowed from the draft-4 byte-range/approved-path
   promise to exactly `tool`, `hook`, `session`, `job`, `target` and
   `registry_digest`: opaque, bounded tokens. Byte ranges and paths are not
   carried.
2. Each policy call emits at most 63 individual observations. When omissions are
   positive, `metadata_incomplete` comes first and its count equals the total
   omissions (engine omissions plus observations beyond 63). This is decided at
   emission and is independent of later sink refusals; see
   [incidents](INCIDENTS.md).
3. Total worker loss while the service is still running returns `busy` after
   about 250 ms of admission wait. After the service has exited, the client
   returns `unavailable`. Neither replays the submitted operation, and the
   consumer continues with its original content.
