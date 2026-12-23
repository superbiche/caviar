# Changelog

## 0.6.0

- Rule table redact-v10, a rule identity change: consumers re-pin and requalify.
  The version after redact-v8 is v10 because the name redact-v9 already belongs to
  another contract. [docs/RULES.md](docs/RULES.md) is now the public specification
  of the rules. `full-1` goes from 33 to 148 rules and `fast-1` from 21 to 125.
  - Both profiles mask more than 100 further token formats: cloud, AI, source
    control, chat, payment, mail, monitoring and database vendors, and webhook
    URLs. Formats and tests come from the documentation of the vendors and from
    MIT sources, with their notices in `docs/THIRD-PARTY-NOTICES.md`.
  - `full-1` also masks PGP, SSH2 and PuTTY private keys, private JWKs and
    password hashes; the short password flags of about 40 commands (`curl -u`,
    `redis-cli -a`, `sshpass -p`), also when the shell glues a quoted password to
    the flag or to the user (`mysql -p'…'`, `curl -u me:'…'`); telling names that
    v8 did not know (`DB_PASS`, `passphrase`, `MASTER_KEY`, `mot de passe`,
    `Passwort`) in assignments, PHP and Ruby arrays, XML, tables, name/value pairs
    and sentences; a token used as the user of a URL, as in a Sentry DSN.
  - `full-1` and `fast-1` leave more ordinary text readable. A name that says
    that its value is no credential now keeps it: pagination cursors
    (`nextPageToken`), CSRF tokens, idempotency tokens that are UUIDs, names of
    variables and headers. So do the messages of validation errors.
  - Both profiles leave a signed S3 or Google Cloud Storage link whole when it
    says that it stops working within the hour (`X-Amz-Expires` or
    `X-Goog-Expires` from 1 to 3600), so that an agent can open it. Every other
    signed link is masked as before.
  - On 761 synthetic texts that the rules were not tuned on, `full-1` masks 477 of
    521 secrets (339 in 0.5.2) and damages 18 of 240 ordinary texts (23).
- Speed: the engine looks for the literals of all rules in one pass and runs a
  rule only where one of its literals is. On 125 MB of real command output,
  `full-1` is 7 times faster than in 0.5.2 and `fast-1` 4 times, with more rules.
- New Python client `InProcessClient`: the engine as a shared library in the
  calling process, for 5 µs a call on 1 KB of text, where a worker takes 100 µs.
  It has no deadline and does not work in the child of a `fork`:
  [python/README.md](python/README.md#in-process-client) compares the two clients.
  The wheel goes from one binary to two and its manifest gains a `library` entry.
- Fix: the Go egress client could report `unavailable` or `worker_failure` for a
  call whose own deadline had passed, when the timeout of the connection expired
  just before the timer of its context. It now always reports `deadline`.
- Fix: a second pass over an already redacted `sshpass -p` command could change
  the output again.
- The build uses Go 1.26.12.

## 0.5.2

- License: Caviar is now MIT. Releases up to 0.5.1 stay under AGPL-3.0-only.
- No rule, marker, hit count, protocol or API change: the code is that of
  0.5.1. The packaged identity changes all the same, because it binds the
  release and the core source tree, whose license headers changed: release
  0.5.2, a new `source`, and so new `full-1` and `fast-1` profile digests. A
  consumer that pins them re-pins when it upgrades. The rules string stays
  `redact-v8`, on the same corpus and reference.
- Tests and tooling since 0.5.1: `mise.toml` selects the qualified Node and
  TypeScript, `make test` defaults the binding to the built source tree, and
  timing-dependent incident, spool and socket tests wait for outcomes.

## 0.5.1

- Fix: 0.5.0 has a known superlinear path. Redacting text that holds a long run
  of word-boundary `ghs_` starts with no dots (for example `-ghs_AAAAAAAA`
  repeated) takes time that grows superlinearly with its length; the published
  redact-v8 contract records that 0.5.0 fails the 500 ms bound of seed
  `perf-73`. Under "redact or report, never prevent", a scrub that runs past
  its deadline lets the original content through with an incident, so on 0.5.0
  that input is a leak path, not only a latency. 0.5.1 scans
  `github-stateless-token` in linear time; `perf-73` at 300 KB measures under
  50 ms in every qualification receipt (bound 500 ms). Upgrade from 0.5.0.
- Outputs are unchanged: every rule, marker and hit count is byte-identical to
  0.5.0.
- 0.5.1 is the first release that conforms to the published redact-v8 contract
  (`~/.agents` `2c7445f`), its performance tier included: every one of the 157
  perf seeds, `perf-73` among them, is within its bound. The packaged identity
  changes: release 0.5.1, the core source tree, and `corpus`, which now names
  the redact-v8 public corpus (`d7c15c06…`) instead of the redact-v7 one. The
  rules string stays `redact-v8`. Consumers re-pin and run the v8 corpus in
  their gate before pinning `redact: 8`.
- Qualification now uses the published redact-v8 public reference as its
  oracle; the 0.5.0 overlay over the v7 reference is retired. The Go corpus
  gate runs the v8 corpus, including its `exact` whole-span assertion.
- Every row is now covered by a linear-time regression test on adversarial
  runs of its candidate prefix and near miss (`redact/linear_test.go`).
- The wheel summary now says redact-v8 (0.5.0's still said redact-v7).
- The Go egress client's packaged release now matches the worker release
  (0.5.0's said `0.5.0rc1`, so a Go 0.5.0 client refused a 0.5.0 service with
  `rules_mismatch`); a test binds the two.

## 0.5.0

- Rule table redact-v8, a rule identity change: consumers re-pin and requalify.
  Five distinctive-prefix rows join both profiles, each masking its whole span:
  `github-stateless-token` (`ghs_APPID_JWT`: the app id, an underscore, then a
  JWT with at least two dots; classic dot-less `ghs_` stays with `github-token`)
  and `gitlab-job-token` (`glcbt-`, legacy and JWT form, with the optional
  instance token prefix `<prefix>-glcbt-` masked too) before `jwt`;
  `cloudflare-token` (`cfast_`, `cfut_`, `cfat_`, `cfk_`), `gemini-auth-key`
  (`AQ.`) and `antiphon-capability-token` (`antiphon_cap_`) after
  `grafana-token`. Anthropic (`sk-ant-usr-`, `-svc-`, `-oat01-`, `-ort01-`)
  and OpenAI (`sk-svcacct-`, hyphenated `sk-proj-`) keys were already masked
  whole by `openai-key`; v8 adds fixtures proving it. Shapes come from the
  vendors' own documentation (cited in `redact/v8_matrix_test.go`).
- GitLab's source validates the instance token prefix as alphanumeric with at
  most 20 characters; its public docs give no grammar. redact-v8 is deliberately
  wider: it masks an optional `<prefix>-` of at most 32 characters
  (`[A-Za-z0-9_-]`, an alphanumeric first, starting at a word boundary; 33 with
  its hyphen) before `glcbt-`. A longer prefix stays wholly visible.
- Recall floors kept on purpose: Cloudflare values need 40 or more characters
  after the prefix (the documented body is 40 characters plus a checksum) and
  `antiphon_cap_` needs 20 or more (the capability token is 43 characters); the
  floors keep identifiers such as `cfut_name` readable. Near-miss tests pin both.
- Retune two false positives (Fibery task 944): `url-credentials` leaves exact
  upper-case documentation passwords (`PASS`, `PASSWORD`, `PASSWD`, `PWD`,
  `SECRET`, `TOKEN`, `PASSPHRASE`) readable; bare `env-secret-assignment`
  values on names ending `_DIRECTORY`, `_DIR`, `_FILE` or `_PATH` stay readable
  only when the whole value is a path (`/`, `./`, `../` or `~/` lead; segments of
  at most 32 characters of `[A-Za-z0-9_.@%:,-]`). A slash-led opaque value with
  `+`, `=` or a longer segment is masked as under redact-v7.
- Known limit, unchanged from redact-v7 and not handled by v8: a credential
  split by a line break (plain, CRLF or backslash-newline) is not matched. v7
  probe of wrapped `ghp_`, `glpat-`, JWT, `pypi-` and `AKIA` values: no marker,
  both halves readable; wrapped `sk-` is masked only up to the break. The five
  v8 rows behave the same.
- fast-1 grows from 16 to 21 rows. The ordered descriptors, profile digests and
  packaged identity change with the rules string.
- The oracle is the pinned public redact-v7 reference plus a hash-pinned Python
  overlay (`scripts/redact_v8_oracle.py`) written independently of the Go engine;
  every campaign verifies both hashes. The differential generator draws every
  twentieth case from the v8 shapes.
- Shapes cross-checked against Betterleaks v1.10.1 `config/betterleaks.toml`
  (MIT): Cloudflare `cf[ua]t_`, Gemini `AQ.` and the legacy GitLab `glcbt-`
  job-token shape. See docs/THIRD-PARTY-NOTICES.md.
- Qualification toolchain moved from Go 1.26.9 to 1.26.11 and from Node 24.18.1
  to 26.13.1; TypeScript stays 6.0.3. The 0.4.2 artifacts keep their recorded
  build provenance (Go 1.26.9 at 06b9afb).
- Document the consumer-facing changes since interface draft 4 (context
  narrowing, 63-observation cap with a leading metadata_incomplete, total worker
  loss answering busy then unavailable) in docs/SERVE.md (F8).

## 0.4.2 (private registries only)

- Add a socket-activated, supervised native service and keyless Python/Node/Go clients.
- Continue original consumer content on failure and emit metadata-only CloudEvents locally.
- Bind full-1 profile identity and full HMAC observations to actually applied redactions.
- Harden existing key-file loading and fixture Git-index isolation at their next-core-touch trigger.
- Document the consumer-facing changes since interface draft 4 (context narrowing, 63-observation cap with leading metadata_incomplete, total-worker-loss busy/unavailable) in docs/SERVE.md.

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
