# Development

The public inputs are lossless gzip plus canonical Base85. Encoding is not
confidentiality. The manifest pins encoded and decoded bytes, size and line
count. No key, CI secret or network call is required. Generate plaintext only
under ignored `tmp/`:

```sh
python3 scripts/prepare.py
```

This materializes the 675-seed published redact-v8 public corpus (`redact-v8-corpus-public-20261204.jsonl`), its public Python reference (the oracle, hash-pinned; no overlay since 0.5.1), and the
supplementary profile URI witness from its own hash-pinned encoded fixture. An
existing altered output, invalid hash, gzip header fields, extra member,
noncanonical encoding, excessive size, traversal or symlink refuses. Never
commit plaintext or print fixture values.

Native gates use the complete corpus, including every perf seed (median of 30
calls after warmup). Installed qualification covers 1,494 comparisons in
plain/keyed text/structured modes and 354 full-route P4 rows. The deterministic
differential campaign uses seed `0xCA6106`, 10,000 cases and 40,000 comparisons.

The offline build requires the exact installed Go 1.26.11-X:nodwarf5 Linux/amd64
compiler and setuptools 80.10.2. Install tools only through your package policy
at exact versions. The project never fetches build dependencies itself.

```sh
python3 scripts/build.py
```

The resulting platform wheel includes the static worker and its identity
manifest. A second isolated build must produce identical wheel bytes. Full
binding qualification runs against an installed wheel, never a source-tree
client import. Its evidence is bound to the exact client, manifest, worker,
corpus and oracle. Installation is a separate authorized package operation.

Before any commit, bootstrap repository-local hooks:

```sh
git config --local core.hooksPath hooks
```

Clones do not inherit that local Git setting. The gate refuses an effective
hooks path other than `hooks`. Source and encoded fixtures must pass the real
TruffleHog scan with no exclusions; GitHub push protection is an additional
publication gate. A refusal stops publication, with no waiver.

Release qualification results bind the exact worker/client, full core-tree
identity, corpus and reference. A changed payload requires new installed-route
qualification; old receipts do not qualify new bytes. Release assets and their
mirrors must match the reviewed wheel hash. The repository's private
vulnerability reporting channel must be enabled before a public push or tag.

## Python compatibility qualification

Build with the qualified CPython 3.14 backend. The 0.5.2 wheel supports
CPython 3.12, 3.13 and 3.14 on Linux/amd64. `make build` performs the offline
build. `make test` prepares the pinned fixtures, verifies provenance, runs
`go test` and `go vet`, and runs unittest discovery using `PYTHON` and the
binding the caller selects through `PYTHONPATH`, such as an installed wheel.
Without one it tests the source tree under `python/`, and runs `make build`
first for the worker artifacts the source tests need.

Generate canonical corpus and differential expectations once under CPython
3.14 with `scripts/canonical_results.py`. Their metadata binds runtime,
reference/corpus pins, generator and output hashes. Expected payloads are
ignored test artifacts, never public fixtures or log output. Each target minor
runs `scripts/qualify_compat.py` against its installed wheel and these same
expectations. No reference is imported into the target interpreter; oracle
preparation and parsing stay outside full-route P4 timings.

Each minor needs its own lifecycle, 1,494 parity, 354 P4 and 40,000 differential
comparison receipts. Do not lower Requires-Python on the existing 0.3.0 wheel
or advertise a target that failed qualification. Publication needs independent
review and its own approval; consumer adoption remains separately owned.

Canonical preparation (CPython 3.14 only):

```sh
python3.14 scripts/canonical_results.py --kind corpus --output tmp/oracle/corpus.jsonl
python3.14 scripts/canonical_results.py --kind differential --output tmp/oracle/differential.jsonl
```

The files use exclusive creation. Preserve their `.meta.json` files and exact
hashes; a partial run must be removed deliberately before a new preparation.
For each minor, select the installed wheel through `PYTHONPATH` and run both
campaigns. For example, with the installed target `compat-040`:

```sh
PYTHONPATH=tmp/delivery-work/installed/compat-040 python3.12 scripts/qualify_compat.py \
  --oracle tmp/oracle/corpus.jsonl --output tmp/qualification-3.12.json
PYTHONPATH=tmp/delivery-work/installed/compat-040 python3.12 scripts/qualify_compat.py \
  --oracle tmp/oracle/differential.jsonl --output tmp/differential-3.12.json
```

Repeat with CPython 3.13 and 3.14 and distinct result paths. Oracle input/output
records are streamed with a 16 MiB per-record limit; no expectation is printed.
The commit gate additionally checks the retained three-minor compatibility
matrix. Legacy direct-reference scripts refuse non-3.14 interpreters.

## Node/TypeScript preparation

The local Node package is aligned at 0.5.2 (worker release 0.5.2) and supports Node >=24 on Linux/x64,
qualified on installed Node 26.13.1. The build uses Node's built-in TypeScript
type erasure, requires no fetched build tool or runtime dependency, and copies
worker/manifest bytes from the exact Python wheel. Type declarations are checked
with installed TypeScript 6.0.3. Earlier Node versions are not qualified.

The repository's `mise.toml` selects Node 26.13.1 and TypeScript 6.0.3 for
commands run inside the checkout, so `make test` and the commit gate do not take
the host's global versions. This holds where `node` and `tsc` resolve through
mise: its shims ahead of any other `node` or `tsc` on `PATH`, or `mise activate`
in the shell. Install both with `mise install`, through Safe.
`tests/test_toolchain.py` fails when `mise.toml` and the versions
`scripts/test_node.py` asserts differ.

`make build-python` builds the wheel without requiring Node; `make build-node`
builds the Node artifact from an existing exact wheel. Aggregate `make build`
builds both wheel and deterministic `dist/superbiche-private-caviar-0.5.2.tgz`;
`make test` includes the existing Python/native gates and source Node lifecycle
and declaration tests. Those source tests are preparation, not installed evidence.
The package API and event-loop deadline limitation are in `node/README.md`.
`python/README.md` is the wheel's long description and `node/README.md` ships in
the npm package: a change to either changes released bytes, so that artifact must
be qualified again. `docs/THIRD-PARTY-NOTICES.md` and `LICENSE` ship in both. The
root `README.md` ships in neither. `tests/test_readme.py` runs its examples and
checks that its install commands name the qualified version and wheel hash, so a
release updates them together.

The installed artifact route is private Forgejo npm `superbiche-npm` under
operator ruling a110 (superseding a100). The package name is
`@superbiche-private/caviar`. Publication belongs to the coordinator, followed
by an exact-version Safe install; no local-artifact retry is authorized.
The first local npm tarball command refused version resolution (rc100); do not
retry or unpack it and label that as an installation. Any install must follow
that ruling, retain exact tarball SHA and Safe receipt, and disable scripts.

After a compliant installation into the exact ignored target
`tmp/delivery-work/installed/node/node_modules/@superbiche-private/caviar`, run the lifecycle
suite with `CAVIAR_NODE_PACKAGE` pointing to that absolute path. Run `python3 scripts/test_node.py --installed` to compile the public declaration
smoke fixture against the installed declarations and retain its real unit receipt. Generate
canonical oracle streams using CPython 3.14 as above, then run:

```sh
node scripts/qualify_node.mjs "$PWD/tmp/delivery-work/installed/node/node_modules/@superbiche-private/caviar" tmp/ts/oracle-corpus.jsonl docs/node-corpus.json
node scripts/qualify_node.mjs "$PWD/tmp/delivery-work/installed/node/node_modules/@superbiche-private/caviar" tmp/ts/oracle-differential.jsonl docs/node-differential.json
```

The drivers stream expectations and never print payload values. Corpus runs
1,494 comparisons and every one of 354 P4 rows, one warmup then median of 30
full-route calls. Differential runs 10,000 deterministic cases / 40,000
comparisons. Run `python3 scripts/finalize_node.py` to bind `docs/node-results.json` to the
exact rebuilt tarball/member hashes, both campaign result hashes and installed
lifecycle/type receipts. It refuses absent receipts or changed installed bytes.
Until those real receipts exist, `scripts/check_node.py` and the pre-commit
hook refuse; no placeholder PASS or source-test substitution is accepted.
The existing 14 hook gates retain their names; JS build/tests/receipt binding
extend their artifact sets, and binary/manifest scanning uses the same real
TruffleHog detector and flags. No source/core/protocol scanner exception is added.

Run Node/Go/worker/scanner gates under `systemd-run --user --scope -p
MemoryMax=4G -p MemorySwapMax=0` with external timeout and child reaping.
Pure-Python oracle generation may use an address-space cap; never apply it to
Go binaries or probes that spawn the worker. Normal host exit cleanup, stopped
worker deadlines, parallel progress and /proc executable leak checks are part
of the lifecycle suite. Public publication and consumer adoption remain separate.

The npm package version 0.5.2 equals `workerRelease` 0.5.2:
only the worker field binds the manifest/ready identity. Private qualification
prereleases rc.1/rc.2 remain immutable. The coordinator publishes the frozen
stable artifact; one exact Safe install with `--ignore-scripts` and full installed
requalification precedes the normal commit and promotion delta review. Consumers
adopt only after that review. The npm package is published to the
private registry only.

## Linear time (P4) and the redact-v8 perf tier

Every row and locator scan must take time linear in the input (redact-v8 P4
statement 2). `redact/linear_test.go` runs adversarial runs of every row's
candidate prefix and near miss at 40 KB and 300 KB in both profiles and fails
on a 300 KB call over 2 s or on superlinear growth;
`CAVIAR_LINEAR_REPORT=1 go test ./redact -run TestLinearAdversarialRuns -v`
prints the growth table and `CAVIAR_LINEAR_REPORT=2` the costliest row per
case. A row whose regex is matched anchored at each candidate must not let a
failed start re-read the run a later start reads: `github-stateless-token`
skips the failed start's base64url run (`failSkipsRun`), as `jwt` does. The
published reference applies the same row from its `\bghs_` locator.

## Contract inputs

Since 0.5.1 the inputs are the published redact-v8 public pair (`~/.agents`
commit `2c7445f`): corpus `d7c15c06…` (675 seeds, 157 perf, 27 `exact`
whole-span seeds) and reference `1e001e82…`, encoded under `fixtures/` and
pinned in `docs/UPSTREAM.json`. The packaged identity's `corpus` is the v8
public corpus. The v7 public pair and the 0.5.0 v8 overlay
(`scripts/redact_v8_oracle.py`) are retired; nothing reads them. The Go corpus
gate enforces the `exact` assertion. A later contract version changes the
same places together: the encoded fixtures and manifests, `docs/UPSTREAM.json`
(`corpus_sha256`, `reference_sha256`, `corpus_fixture`, `corpus_counts`,
`public_inputs`, `contract_commit`, `spec_sha256`), `egress/identity.go`,
`redact/corpus_test.go` (pin and counts) and every installed receipt.
