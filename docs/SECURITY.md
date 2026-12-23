# Security and supported use

Consumer redaction failures must not prevent flow: preserve the original
integrated content and emit an incident without the value, excerpt or key.
The strict worker still refuses missing/invalid keys, artifact/identity skew,
unsupported representations and malformed frames. A failure is not a successful
redaction, and an incident queued locally is not a durable/hub acknowledgement.
Async owner sweeps and operator rotation are separate remediation surfaces.

One HMAC key belongs to each trust domain, shared only across that domain's
approved fleet machines. It is not a per-instance random key or a global key
shared across domains. Direct workers initialize through private stdin. The
socket service receives `LIAISON_EGRESS_REDACT_KEY` through a systemd encrypted
credential; clients have no key. Never pass keys via argv/environment or print
credential files. Display markers retain eight hex characters; inventory matching
uses the full `hmac-sha256:v1:` fingerprint on actually applied redactions.

The in-process Python client keeps the key and the text in the memory of the
calling process and runs the engine there: a crash of the engine ends that
process. It checks the SHA-256 of the library against the packaged manifest
before it loads it, then the identity that the library states. As for the worker,
this finds a damaged or mixed installation. It is no protection from someone who
can write to the installed package. A panic of the engine is a `core_failure`
without a stack trace, and the failed call gives no partial result.

Socket access is same-UID and filesystem-private, not isolation from a malicious
same-UID process. Such a process may impersonate a service, read user memory or
use it as an HMAC oracle. Profile/source/corpus/release checks prevent accidental
skew; they do not authenticate against a compromised account. Client input trees
must remain stable until the call returns. Node deadlines additionally require
an adequately responsive host event loop.

Redaction follows a fixed contract, not entropy guesses or an LLM. It cannot
promise detection of every secret. Unsupported inputs and uncovered encoded or
boundary shapes must be reported without claiming coverage. `value()` preserves
JSON meaning, not serialized bytes; never use it to rewrite stored JSON/JSONL
whose byte identity outside redacted spans is required.

Incident metadata is caller-declared, opaque addressing, never payload data.
Do not put values, excerpts, arbitrary paths, command lines or token-like labels
into metadata. Local disk failure, quota exhaustion, process crash or SIGKILL can
lose queued incidents: the consumer still continues, exposes delivery failure
and cannot claim the record was durably reported. Local sinks are private and
bounded; the later forwarder owns durable cursors and hub receipt verification.

Synthetic conformance fixtures are losslessly encoded for source scanners.
Encoding is not encryption or a security boundary. The decoded hash establishes
fixture identity. Plaintext materialization stays in ignored tmp/, never logs.

## Reporting vulnerabilities

Use GitHub private vulnerability reporting for
[superbiche/caviar](https://github.com/superbiche/caviar/security/advisories).
Select **Report a vulnerability** and provide a synthetic reproduction,
affected version and impact. Never include real credentials or private
transcripts in public issues or reports. Ordinary issues are for non-sensitive
bugs; suspected vulnerabilities belong in the private reporting channel.

Publication requires installed qualification, independent review and real
source/artifact scans. GitHub publication additionally requires its push
protection; a refusal stops publication without waiver. The private
registries receive only the exact qualified wheel and npm package.
