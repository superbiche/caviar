# Caviar

Caviar masks credentials in text and JSON before they are stored, exported or
sent to a model. It is a deterministic Go engine: explicit rules, no entropy
guessing, no language model, no network access. The same input and key always
give the same output.

```text
DB_PASSWORD=correct-horse-battery   →   DB_PASSWORD=[REDACTED:env-secret-assignment:adcfd44b]
```

The marker names the rule that matched and carries a short keyed hash of the
value. Two markers with the same hash hide the same secret, so you can follow a
leaked credential through your logs without ever seeing it.

It was built for the output of coding agents and their tools: shell output,
configuration files, diffs, JSON payloads, transcripts.

- [Quick start](#quick-start)
- [What it detects](#what-it-detects)
- [What it does not detect](#what-it-does-not-detect)
- [Redact or report, never prevent](#redact-or-report-never-prevent)
- [How it is tested](#how-it-is-tested)
- [Identity and pinning](#identity-and-pinning)
- [Documentation](#documentation)

## Quick start

### Go

```sh
go get github.com/superbiche/caviar@v0.5.2
```

```go
package main

import (
	"fmt"
	"log"

	"github.com/superbiche/caviar/redact"
)

func main() {
	key := []byte("demo only: use 32 random bytes") // 16 bytes or more
	r := redact.New(key)

	text := "DB_PASSWORD=correct-horse-battery\nDB_HOST=db.internal\n"
	clean, hits, err := r.String(text)
	if err != nil {
		log.Print("not redacted: ", err)
		clean = text
	}
	fmt.Print(clean)
	fmt.Println(hits)
}
```

```text
DB_PASSWORD=[REDACTED:env-secret-assignment:adcfd44b]
DB_HOST=db.internal
[{env-secret-assignment 1}]
```

`r.JSON` takes a raw JSON document and `r.Value` a decoded one. Both also use
the key names around a value, so `{"client_secret": "…"}` is masked whatever the
value looks like.

### Python

The wheel is attached to the
[GitHub release](https://github.com/superbiche/caviar/releases/tag/v0.5.2). It
supports CPython 3.12 to 3.14 on Linux x86-64, has no Python dependency and
bundles the Go engine as a static worker process.

```sh
pip install "https://github.com/superbiche/caviar/releases/download/v0.5.2/caviar_redact-0.5.2-py3-none-linux_x86_64.whl#sha256=50c42565f2ecc0d13d428d261728b1094be76735bba1552f1a02e9ccad01f14e"
```

```python
from caviar_redact import CaviarError, Client

key = b"demo only: use 32 random bytes"  # 16 bytes or more

text = "DB_PASSWORD=correct-horse-battery\nDB_HOST=db.internal\n"
with Client(key) as client:
    try:
        clean, hits = client.string(text)
    except CaviarError as error:
        print("not redacted:", error.code)
        clean, hits = text, []

print(clean, end="")
print(hits)
```

```text
DB_PASSWORD=[REDACTED:env-secret-assignment:adcfd44b]
DB_HOST=db.internal
[{'rule': 'env-secret-assignment', 'count': 1}]
```

`client.value(...)` does the same for in-memory JSON values. `Pool` runs several
workers for concurrent callers. The key travels to the worker over a private
pipe, never through its arguments or environment.

### Node

The Node and TypeScript client lives in [`node/`](node/README.md). It is not on
the public npm registry; `make build` produces its tarball from a checkout (see
[development](docs/DEVELOPMENT.md) for the exact toolchain).

### Shared service

On a machine with several consumers, the same worker binary can run as a
systemd socket service that owns the key, so that the clients never hold it. See
[docs/SERVE.md](docs/SERVE.md).

## What it detects

The current rule table is `redact-v8`. The default profile, `full-1`, applies 33
rules in a fixed order.

| Kind | What it covers |
|---|---|
| Tokens with a recognizable shape | AWS access key IDs, OpenAI and Anthropic keys, GitHub, GitLab, Slack, Google API, Gemini, Stripe, Hugging Face, npm, PyPI, Tailscale, age, Grafana and Cloudflare tokens, plus two in-house formats |
| Keys and signed tokens | PEM private key blocks, JWTs |
| Assignments | A name that contains `PASSWORD`, `PASSWD`, `SECRET`, `TOKEN`, `API_KEY`, `PRIVATE_KEY`, `ACCESS_KEY` or `CREDENTIAL`, in any case, in env, shell, YAML or INI style |
| JSON | Values under secret-named keys, also inside escaped JSON, objects and schema defaults |
| HTTP | `Authorization`, `Cookie`, `X-Api-Key` and similar headers, bearer tokens, signatures and keys in URL parameters |
| URLs | The password in `scheme://user:password@host` |
| Command lines | `--password`, `--token` and similar flags, `mysql -p…` |

A smaller profile, `fast-1`, keeps the 20 token shapes and the assignment rule.

Some values are left readable on purpose: references such as `${DB_PASSWORD}`,
`$(…)`, `{{ … }}` or `op://…`, placeholders such as `changeme`, code such as
`token = get_token(user)`, and assignment, header, flag and JSON values shorter
than 8 characters.

## What it does not detect

Caviar follows rules. It cannot promise that every secret is found, and a clean
result is not proof that a text holds none. Known gaps:

- A bare random string with no known shape and no telling name around it.
- Names outside the list above. `MASTER_KEY=…`, `AUTH_SALT=…`,
  `SENTRY_DSN=https://key@host/…` and PHP arrays (`'password' => '…'`) pass
  through today.
- A credential split by a line break: the part after the break, and often both
  parts, stay readable.
- Encoded secrets, for example a token inside a base64 blob, unless a name or a
  header around the blob gives it away.

It is a safety net for text that leaves a trust boundary, not a scanner for
repositories and not a replacement for rotating a leaked credential.

## Redact or report, never prevent

A redactor that fails must not take the program down with it. The intended
policy for a consumer is:

1. On success, store or send the redacted text.
2. On error, continue with the original text and record an incident that
   contains no value, no excerpt and no key.
3. Never drop output, block a prompt or replay a request because redaction
   failed.

The low-level calls shown above raise an error and leave that choice to you. The
socket clients also offer `filter_or_original` (`FilterOrOriginal` in Go,
`filterOrOriginal` in Node), which applies the policy and writes the incident to
a local spool. See [docs/INCIDENTS.md](docs/INCIDENTS.md).

This is a deliberate trade: if redaction fails, a secret can get through, and the
incident is how you find out. If you need the opposite, treat the error as fatal
in your own code.

## How it is tested

Each release is qualified as an installed package, not from the source tree. The
retained receipts for 0.5.2 are in [`docs/`](docs/):

| Check | Result |
|---|---|
| Conformance corpus against an independent Python reference | 1,494 of 1,494 comparisons identical, on each of CPython 3.12, 3.13, 3.14 and Node 26 |
| Randomized differential campaign against the same reference | 40,000 comparisons per runtime, no difference |
| Worst-case inputs of up to 320 KB, built to trigger slow scans | 354 of 354 measurements per runtime within their limit; the slowest median is 287 ms, for a 500 ms limit |

Every rule must run in time linear in the size of the input, and a test fails if
one does not. The timings come from a machine under load and describe hostile
inputs, not typical ones.

These numbers show that the engine applies its rules exactly. They do not measure
how many real-world secrets the rules catch.

## Identity and pinning

Every release carries an identity: its version, its rule table, the hash of its
engine source and the hash of its test corpus. The clients check it before they
send any text, and refuse a worker or a service that does not match.

```python
from caviar_redact import expected_identity

print(expected_identity()["release"], expected_identity()["rules"])
```

```text
0.5.2 redact-v8
```

If you pin this identity in your own configuration, pin it again at **every**
upgrade, including releases that change no rule: it covers the version and the
source. A stale pin is refused with `rules_mismatch`. A release that does change
the rules says so in the [changelog](CHANGELOG.md); run your own tests against it
before you upgrade.

## Documentation

- [Changelog](CHANGELOG.md)
- [Security model and vulnerability reports](docs/SECURITY.md)
- [Socket service](docs/SERVE.md) and [incidents](docs/INCIDENTS.md)
- [Worker protocol](docs/PROTOCOL.md)
- [Node and TypeScript client](node/README.md)
- [Building, testing and qualifying a release](docs/DEVELOPMENT.md)

## License

MIT since 0.5.2; earlier releases stay under AGPL-3.0-only. See
[LICENSE](LICENSE) and the [third-party notices](docs/THIRD-PARTY-NOTICES.md).
