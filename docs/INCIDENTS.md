# Local metadata-only incidents

The Caviar continuation overlay preserves original content on redaction error
and attempts a CloudEvents 1.0 JSONL record. No event accepts the original value,
excerpt, arbitrary command or credential. Configuration and context use opaque
names/IDs only; content disguised as a metadata name remains forbidden.

Events have specversion, UUID id, source urn:caviar:instance:<opaque-instance>,
type me.superbiche.caviar.incident.v1, time, datacontenttype application/json,
nullable subject, and data schema caviar-incident/1. Data contains kind, class,
prio, pass, consumer, instance, store_source, trust_domain, key_epoch, identity,
rule_profile, rule, fingerprint, count, code, signal, exposure, context,
occurred_at (currently null), observed_at and findings_omitted. Context permits
only tool/hook/session/job/target/registry_digest, opaque bounded tokens.

Kinds are secret_observed, redaction_failed, boundary_unrewritable,
incident_delivery_failed, metadata_incomplete and sweep_signal.
Each policy call emits at most 63 individual observations (the existing
64-event queue bound minus one). Before those observations, a positive
`findings_omitted = engine omissions + max(0, observations - 63)` emits exactly
one metadata_incomplete marker with signal findings_omitted and that explicit,
final value in both count and findings_omitted. With zero omissions there is no
marker. It describes what the policy chose not to emit, not what the sink later
refused. Later enqueue failures remain truthful Delivery.failed receipts and
never change that marker. A queue already full from a previous call may refuse
the marker like any other event. It is not delivery_failed, and carries no
secret or invented fingerprint. Failure class 1 is unavailability,
class 2 outside the supported contract, class 3 a boundary that cannot rewrite.
A pass-1 observed redaction is priority 2/local_only; storage_seen raises it to
priority 1. An unavailable record is priority 1 possible exposure, not proof
that it contains a secret. Unavailable fingerprints/rules are null, never made
from caller content by a fallback redactor. Full HMAC fingerprints are emitted
only for edits actually applied by the keyed worker.

## Shared filesystem spool

Default `$XDG_STATE_HOME/caviar/incidents`, otherwise
`~/.local/state/caviar/incidents`. Final directory mode is 0700, all files 0600,
owned by the effective UID. Descriptor-relative no-follow walks refuse symlink
ancestors before creating descendants. All languages share `events.open.jsonl`
and the permanent zero-byte `.append.lock`; never remove or replace that lock
while producers or a forwarder can run.

A producer holds `flock(LOCK_EX|LOCK_NB)` on `.append.lock` around byte-quota
check, rotation and one `write()` of one newline-terminated record. Each admission attempt
is bounded by 50 ms, not an indefinite blocking flock. Known contention or a
pre-write admission expiry retains the same bounded queued record and retries
asynchronously; it does not count as failed or enter a writer-wide backoff. Shared host budget is
256 MiB of logical event bytes, not a count of processes/writers. A record is
at most 8 KiB. The active segment rotates before an append would exceed 8 MiB:
atomic `renameat2(RENAME_NOREPLACE)` to a random `segment-<32hex>.jsonl`, then
create a fresh active file. A sealed segment is immutable; close does not rotate
a short segment. The lock is kernel-released on process death. Ordinary fdatasync and directory
fsync run after releasing it; a held file descriptor survives another producer
renaming that inode. Rare rotation synchronizes the old tail before sealing it.
Quota, rotation and the single record write remain serialized.

Quota enumeration is bounded at 4,098 entries including lock/tail; unknown,
nonregular, linked, permissive, oversized or unexpected files refuse delivery,
never get deleted or reinterpreted. Only cooperating Caviar producers and the
future forwarder should use this private directory. A partial write is never
retried/truncated: the next producer seals a non-newline tail before continuing.
The incomplete fragment remains evidence, not an accepted event. Clients never
evict unacknowledged records or reclaim space by age.

Enqueue remains 64 events / 256 KiB per writer. Disk work is asynchronous;
close drains at most 50 ms and enqueue returns queued, not durable/forwarded/
accepted/acknowledged. An isolated or ambiguous I/O failure increments failed for that record only.
Persistent unsafe mode/layout, permissions, read-only filesystem or storage
quota/space faults make subsequent delivery fail during a 60 s backoff.
Contention never starts that backoff; sustained contention can fill the existing
queue and cause an explicit enqueue refusal. Actual failures emit only the fixed notice
`caviar: incident_delivery_failed`. No user content, exception or path appears.
The original caller flow is never affected. The 50 ms lock admission bound does
not bound kernel disk I/O latency; disk work never runs on the hook's main thread.
SIGKILL/host failure can lose queued records; local reporting is best effort.

Python uses stdlib fcntl; native Go uses the existing pinned Linux syscall
adapter. Node isolates delivery in an unref'd standard Worker, then spawns the
verified **same bundled binary** with the keyless `incident-append` subcommand,
not a second executable or daemon. Its bounded framed stdin carries only the
spool path and validated metadata record, no credential/env key. The helper
revalidates the closed metadata schema, caps input at 16 KiB and record at 8 KiB,
and has a separate 50 ms framed-input admission limit and 50 ms lock-attempt
limit. It returns only written/retry/blocked/failed; retry guarantees no record
byte was written. The append has no outer timeout that could race a write
and falsely claim retry. Node has a 100 ms external reap cutoff; unknown killed-helper results are
ambiguous single-record failures, never replayed or turned into 60 s backoff;
its caller still waits no more than the existing 50 ms close drain. Child
errors precede optional pipe access and absent PIDs are never signaled.

The M3 forwarder must take LOCK_SH on `.append.lock` when reading producer data,
including active-tail snapshots; own cursor/checkpoint state stays outside the
producer spool. It never rewrites producer segments. Incomplete tails are not
accepted. Reclamation and hub acceptance are not implemented in this slice.


Fingerprint bytes are exactly those passed to the existing marker HMAC, not a
new normalization or raw-secret RPC. Structured numbers use their contractual
numeric spelling; text inside serialized JSON can hash its escaped spelling,
while value() hashes the decoded string. Composite blocks may not equal an
inventory item's stored value. Domain/epoch plus full digest are evidence for
matching, not proof that Infisical enrichment will succeed or authority to
revoke a credential automatically. Displayed eight-hex markers stay unchanged.
