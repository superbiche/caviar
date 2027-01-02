# Development

The public inputs are lossless gzip plus canonical Base85. Encoding is not
confidentiality. The manifest pins encoded and decoded bytes, size and line
count. No key, CI secret or network call is required. Generate plaintext only
under ignored `tmp/`:

```sh
python3 scripts/prepare.py
```

This materializes the redact-v14 corpus (2,127 seeds), its Python reference (the
oracle) and the supplementary profile URI witness, each from its own hash-pinned
encoded fixture. An
existing altered output, invalid hash, gzip header fields, extra member,
noncanonical encoding, excessive size, traversal or symlink refuses. Never
commit plaintext or print fixture values.

Native gates use the complete corpus, including every perf seed (median of 30
calls after warmup). Installed qualification covers 4,712 comparisons in
plain/keyed text/structured modes and 478 full-route P4 rows. The deterministic
differential campaign uses seed `0xCA6106`, 10,000 cases and 40,000 comparisons.
In Python, each comparison and each P4 row runs through both clients, the worker
client and the in-process client.

The offline build requires two exact tools on Linux/amd64: Go 1.26.12 and zig 0.17.1
(the C compiler and linker of the shared library). `mise.toml` pins them, and
`scripts/build.py` reads the pins there: it refuses any other version. Both must
resolve through mise, as `node` and `tsc` do ([below](#nodetypescript-preparation)).
`scripts/archives.py` writes the wheel and the npm archive with the standard library
of Python alone, and stores their members uncompressed, because two versions of zlib
compress one input to different bytes. So an upgrade of the system's packages does
not change the build. To move to a new version, change `mise.toml`, install it
and qualify the release again. Install tools only through your package policy at
exact versions. The project never fetches build dependencies itself.

```sh
python3 scripts/build.py
```

The resulting platform wheel includes the static worker, the shared library
`libcaviar-redact.so` (Go `c-shared`, built from `cmd/redact-library`) and the
identity manifest of both. A second isolated build must produce identical wheel
bytes. zig brings its own C library interface, so the library does not depend on the
C compiler or the C library of the build machine; it runs on glibc 2.28 or later.
The manifest states the Go and zig versions of the two binaries. Full
binding qualification runs against an installed wheel, never a source-tree
client import. Its evidence is bound to the exact client, manifest, worker,
library, corpus and oracle. Installation is a separate authorized package operation.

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

Build with the qualified CPython 3.14 backend. The 0.8.0 wheel supports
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

Each minor needs its own lifecycle, 4,712 parity, 478 P4 and 40,000 differential
comparison receipts. Do not advertise a target that failed qualification. Publication needs independent
review and its own approval; consumer adoption remains separately owned.

Canonical preparation (CPython 3.14 only):

```sh
python3.14 scripts/canonical_results.py --kind corpus --output tmp/oracle/corpus.jsonl
python3.14 scripts/canonical_results.py --kind differential --output tmp/oracle/differential.jsonl
```

The files use exclusive creation. Preserve their `.meta.json` files and exact
hashes; a partial run must be removed deliberately before a new preparation.
For each minor, select the installed wheel through `PYTHONPATH` and run both
campaigns. For example, with the installed target `compat-080`:

```sh
PYTHONPATH=tmp/delivery-work/installed/compat-080 python3.12 scripts/qualify_compat.py \
  --oracle tmp/oracle/corpus.jsonl --output tmp/qualification-3.12.json
PYTHONPATH=tmp/delivery-work/installed/compat-080 python3.12 scripts/qualify_compat.py \
  --oracle tmp/oracle/differential.jsonl --output tmp/differential-3.12.json
```

Repeat with CPython 3.13 and 3.14 and distinct result paths. Oracle input/output
records are streamed with a 16 MiB per-record limit; no expectation is printed.
The commit gate additionally checks the retained three-minor compatibility
matrix. Legacy direct-reference scripts refuse non-3.14 interpreters.

## Node/TypeScript preparation

The local Node package is aligned at 0.8.0 (worker release 0.8.0) and supports Node >=24 on Linux/x64,
qualified on installed Node 26.13.1. The build uses Node's built-in TypeScript
type erasure, requires no fetched build tool or runtime dependency, and copies
worker/manifest bytes from the exact Python wheel. Type declarations are checked
with installed TypeScript 6.0.3. Earlier Node versions are not qualified.

The repository's `mise.toml` selects Node 26.13.1 and TypeScript 6.0.3 for
commands run inside the checkout, as it does Go and zig, so `make test` and the
commit gate do not take the host's global versions. This holds where the tools
resolve through mise: its shims ahead of any other `node`, `tsc`, `go` or `zig` on
`PATH`, or `mise activate` in the shell. Install the four with `mise install`,
through Safe.
`tests/test_toolchain.py` fails when `mise.toml` and the versions
`scripts/test_node.py` asserts differ.

`make build-python` builds the wheel without requiring Node; `make build-node`
builds the Node artifact from an existing exact wheel. Aggregate `make build`
builds both wheel and deterministic `dist/superbiche-private-caviar-0.8.0.tgz`;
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
4,712 comparisons and every one of 478 P4 rows, one warmup then median of 30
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

The npm package version 0.8.0 equals `workerRelease` 0.8.0:
only the worker field binds the manifest/ready identity. Private qualification
prereleases rc.1/rc.2 remain immutable. The coordinator publishes the frozen
stable artifact; one exact Safe install with `--ignore-scripts` and full installed
requalification precedes the normal commit and promotion delta review. Consumers
adopt only after that review. The npm package is published to the
private registry only.

## Linear time (P4)

Every row, every guard and the pass that locates the literals must take time
linear in the input. `redact/linear_test.go` and `redact/late_linear_test.go` run
adversarial runs of every row's candidate prefix and near miss at 40 KB and
300 KB in both profiles. They fail on a 300 KB call over 2 s and on superlinear
growth. A case over its bound is measured again alone, because these tests share
the machine with others.
`CAVIAR_LINEAR_REPORT=1 go test ./redact -run TestLinearAdversarialRuns -v`
prints the growth table and `CAVIAR_LINEAR_REPORT=2` the costliest row per
case. A row whose regex is matched anchored at each candidate must not let a
failed start re-read the run a later start reads: `github-stateless-token`
skips the failed start's base64url run (`failSkipsRun`), as `jwt` does.

The perf tier of the corpus states the same condition for the clients: each seed
has a bound in milliseconds for the whole call.

## Change the rules

[RULES.md](RULES.md) is the specification. The repository holds four statements of
the rules, which must agree:

| Statement | Where | Written from |
| --- | --- | --- |
| Specification | `docs/RULES.md` | The decision to change a rule |
| Engine | `redact/` | The specification |
| Python reference, the oracle | `fixtures/redact-v14.reference.*` | The specification alone, by an author who does not read the engine |
| Corpus | `fixtures/redact-v14.corpus.*` | The specification; expected outputs checked against both |

A difference between the engine and the reference is a question about the
specification: answer it there first, then correct the side that was wrong.

The additions from redact-v10 to redact-v13 share authors between the engine and
the reference. For redact-v14, another model wrote the reference from the
specification alone. Agreement alone cannot establish that the rules are correct.

`TestTheRulesDocument` compares the tables of `RULES.md` to the engine;
`CAVIAR_WRITE_RULES=1 go test ./redact -run TestTheRulesDocument` writes them.

After a change, put the plaintext corpus and reference under `tmp/` and run:

```sh
python3 scripts/pin.py --corpus tmp/redact-v14-corpus.jsonl --reference tmp/redact-v14-reference.py
```

It encodes the fixtures and writes every pin: `docs/UPSTREAM.json`,
`docs/RULE-PROFILES.json` and `egress/identity.go`. The source pin is the git tree
of `redact/`, its tests included, so a change to any file there changes the
identity of the worker and of the library, and needs a new build and a new
qualification. A released rules version never changes: new rules take a new name.
