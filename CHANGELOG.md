# Changelog

## 0.8.0

- Rule table redact-v14, a rule identity change: consumers re-pin and requalify.
  `env-secret-assignment` no longer masks what stands beside the name of a
  credential and is none. In a week of outputs of coding agents it was the only
  rule of `fast-1` that fired on ordinary work, and most of what it masked was no
  secret. It now leaves readable a *setting*
  ([docs/RULES.md](docs/RULES.md#guards)):
  - the name of a kind of credential or of the variable that holds one
    (`access_key`, `REDIS_PASSWORD`), and a place in a vault (`GitHub bot:token`);
  - a path in quotes, from a known folder or to a file with an extension;
  - a value that SOPS encrypted (`ENC[AES256_GCM,data:…`), a YAML tag
    (`!reference`), a command that prints the credential, and the code after a
    string that ends with the name (`"?token=" + token`);
  - a cell of a table of credentials (`API_KEY: refreshed=2027-01-02`);
  - a test value that says so (`fake-token-1`).

  Words that people type as a password (`my-secret-key`, `staging-password`),
  a user and its password (`service_account:secret`) and a word that can be one
  (`db_password: encrypted`) stay masked, and so does any value with a part that
  mixes letters and digits as a token does.
- The guards on a *call*, on a name that *describes* a credential and on a
  systemd credential also take a Go literal (`&logical.Secret{`), `…_NAMESPACE`,
  `LoadCredential=name:%h/…` and `ImportCredential=name`. They apply to every row
  that has these guards.

## 0.7.0

- Rule table redact-v13, a rule identity change: consumers re-pin and requalify.
  This combines the two unreleased candidates v11 and v12. `full-1` goes
  from 148 to 150 rules and `fast-1` from 125 to 128.
  - Password names ending in a separate `pw` component, including `userPw`,
    now work consistently in text and in structured data.
  - A no-break space (U+00A0 or U+202F) between a name and its sign is a blank, so
    `full-1` masks the value of `Mot de passe : …` as French typography writes it
    (#3503).
  - `full-1` masks the password of a second glued flag in one MySQL command, as in
    `mysql -p -p'…'` (#3504).
  - `signed-url-param` stops at a backtick, so `full-1` also leaves a short-lived
    link whole in inline code. A short-lived link now needs a signature of 64
    hexadecimal digits or more: without one, every value under the names that sign
    a link is masked as in any other link (#3505).
  - No row masks again a value that is already a mask: stars, `[REDACTED]` and the
    like, with the punctuation that follows them, and the exact marks of Hermes
    Agent (`«redacted:secret-source»`, `«redacted:ghp_…»`). A mark with any other
    text in it is still read as a value (#2383).
  - `fast-1` now masks a JWT wherever it stands, as `full-1` does. An `x-api-key`
    header that carries one passed through it whole (#2235).
  - Both profiles mask the session tokens and tickets of Warden (`wds.`, `wdt.`,
    and `cws.` of older versions) and the tokens that Memoire issues (`mem_`)
    (#2235). These rows run last, so a value that redact-v10 masks whole stays
    masked whole.
  - Fix: `value()` lost an entry when two keys of an object became the same, such
    as a raw token beside the marker that an earlier run had left for it. Every
    entry now stays: the second key gets `#2`, the third `#3`
    ([docs/RULES.md](docs/RULES.md#structured-values)) (#807).
  - The corpus and the random campaign hold letters that Unicode 15.1 and 16
    added, and the exact bound of the GitLab instance prefix (#2236).
- Fix: redacting a structured value leaves the caller’s arrays intact, even on error.
- Fix: `close()` ends a call of the Python clients that is about to wait for its
  worker or its socket. That call slept until its deadline, and could then report
  `worker_failure`, `artifact` or `deadline`. It now reports `closed` at once
  (#804, #3701).
- Fix: an interrupted socket call no longer leaves part of a frame on a connection
  that the next call uses again (#3701).
- The build takes Go 1.26.12 and zig 0.17.1 from `mise.toml` and refuses any other
  version, so an upgrade of the system's packages changes nothing in it (#2193).
  - zig replaces gcc for the shared library, whose bytes no longer depend on the
    build machine. `InProcessClient` now runs on glibc 2.28 or later, instead of
    2.34.
  - The wheel and the npm archive no longer depend on the setuptools and the zlib of
    the build machine. Their members are stored, not compressed: the wheel is about
    8 MB instead of 3.3 MB.
- Documentation: when to pin the identity again, and what the third-party notices
  cover (#3462).
- Tests: the incident, close and stalled-worker tests wait for outcomes, also on a
  loaded machine (#2394, #2512, #2688).

## 0.6.0

- Rule table redact-v10, a rule identity change: consumers re-pin and requalify.
  The version after redact-v8 is v10 because the name redact-v9 already belongs to
  another contract. [docs/RULES.md](docs/RULES.md) is now the public specification
  of the rules. `full-1` goes from 33 to 148 rules and `fast-1` from 21 to 125.
  - Both profiles mask more than 100 further token formats: cloud, AI, source
    control, chat, payment, mail, monitoring and database vendors, and webhook
    URLs. The formats are the ones that the vendors make public. No row is copied
    from another scanner.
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

## 0.4.0

- Add `Pool`, a bounded pool of N serial workers for concurrent calls. Each
  client keeps its own worker process and trust-domain key copy; admission
  waits at most `acquire_timeout` before refusing `busy`. `close()` is terminal
  and idempotent. Adds `invalid_size` and `invalid_acquire_timeout` codes.
- npm package `@superbiche-private/caviar` 0.4.0, published the day after the `v0.4.0` tag, which does not hold it: add the private Node/TypeScript Client and bounded Pool over the existing native worker, with installed corpus/P4/differential qualification.
- Permit natural host exit with idle workers; match Python artifact errors before spawn, clarify Pool input stability and declare the internal protocol decoder.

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
