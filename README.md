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
go get github.com/superbiche/caviar@v0.8.0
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

Download the wheel from the
[GitHub release](https://github.com/superbiche/caviar/releases/tag/v0.8.0). It
supports CPython 3.12 to 3.14 on Linux x86-64 and has no Python dependency. It
bundles the Go engine twice: as a static worker process and as a shared library.

```sh
pip install "https://github.com/superbiche/caviar/releases/download/v0.8.0/caviar_redact-0.8.0-py3-none-linux_x86_64.whl#sha256=adce8893b9f0338181dd18ec6b0f2b6479188c4a0b0cc755209b97e204bf2ee5"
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

When each call must cost microseconds, load the engine in your own process:

```python
from caviar_redact import InProcessClient

key = b"demo only: use 32 random bytes"

with InProcessClient(key) as client:
    clean, hits = client.string("DB_PASSWORD=correct-horse-battery")
print(clean)
```

```text
DB_PASSWORD=[REDACTED:env-secret-assignment:adcfd44b]
```

It gives the same results, and several threads can call it at the same time. You
give up three things: the deadline of a call, the separate process that holds the
key, and use after a `fork`. It needs glibc 2.28 or later. The
[Python guide](python/README.md#in-process-client) compares the two.

### Node

The Node and TypeScript client lives in [`node/`](node/README.md). It is not on
the public npm registry; `make build` produces its tarball from a checkout (see
[development](docs/DEVELOPMENT.md) for the exact toolchain).

### Shared service

On a machine with several consumers, the same worker binary can run as a
systemd socket service that owns the key, so that the clients never hold it. See
[docs/SERVE.md](docs/SERVE.md).

## What it detects

The current rule table is `redact-v14`. The default profile, `full-1`, applies
150 rules in a fixed order. [docs/RULES.md](docs/RULES.md) states every one of
them.

| Kind | What it covers |
|---|---|
| Tokens with a recognizable shape | More than 120 formats: cloud, AI, source control, chat, payment, mail, monitoring and database vendors, webhook URLs, password hashes |
| Keys and signed tokens | PEM, PGP, SSH2 and PuTTY private keys, JWTs, private JWKs |
| Assignments | A name that contains `PASSWORD`, `PASSWD`, `SECRET`, `TOKEN`, `API_KEY`, `PRIVATE_KEY`, `ACCESS_KEY` or `CREDENTIAL`, in any case, in env, shell, YAML or INI style |
| Other telling names | `DB_PASS`, `passphrase`, `MASTER_KEY`, `mot de passe`… in assignments, PHP and Ruby arrays, XML, tables, name/value pairs and sentences |
| JSON | Values under secret-named keys, also inside escaped JSON, objects and schema defaults |
| HTTP | `Authorization`, `Cookie`, `X-Api-Key` and similar headers, bearer tokens, signatures and keys in URL parameters |
| URLs | The password in `scheme://user:password@host`, a token used as the user |
| Command lines | `--password`, `--token` and similar flags, and the short flags of about 40 commands: `curl -u`, `mysql -p…`, `redis-cli -a`, `sshpass -p` |

A smaller profile, `fast-1`, keeps the token shapes and the assignment rule.

Some values are left readable on purpose:

- references such as `${DB_PASSWORD}`, `$(…)`, `{{ … }}` or `op://…`,
  placeholders such as `changeme`, and code such as `token = get_token(user)`;
- values whose name says that they are no credential: the cursor of a list
  (`nextPageToken`), a CSRF token, the text of a validation error;
- in an assignment, what says where a credential is, what kind it is, or that it is
  none: a path, a place in a vault, the name of a variable, a value encrypted by
  SOPS, `fake-token-1`;
- a signed S3 or Google Cloud Storage link that says that it stops working within
  the hour and has a signature field of at least 64 hexadecimal digits.
  Caviar checks the format only. It does not verify the signature or the
  contents of the session token in an eligible link.
- assignment, header, flag and JSON values shorter than 8 characters.

## What it does not detect

Caviar follows rules. It cannot promise that every secret is found, and a clean
result is not proof that a text holds none. Known gaps:

- A bare random string with no known shape and no telling name around it.
- A short or simple password under a name that is only a hint, and names in
  languages other than English, French and German.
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

The 0.8.0 corpus has 2,127 cases. On CPython 3.12, 3.13 and 3.14,
the installed worker and in-process clients each matched the Python reference
on all 4,712 corpus comparisons and 40,000 randomized comparisons. All 478
timed measurements per client and runtime stayed within budget. For the rules of
0.8.0, another model wrote the reference from the specification alone. Up to
0.7.0, the additions to the reference and the Go engine share authors. Agreement
alone cannot show which secrets the rules miss.

The installed Node package passed the same 4,712 corpus comparisons, 40,000
randomized comparisons and 478 timing checks on Node 26.13.1. The
[Python receipts](docs/compatibility-results.json) and
[Node receipts](docs/node-results.json) identify the exact artifacts tested.

For the 0.6.0 detection study, another model wrote 761 texts without seeing
the repository. We ran the last two versions on those same texts using the
in-process client. A text counts as protected only when all its labeled secrets
disappear.

| Profile | Protected in 0.7.0 and in 0.8.0 | Ordinary texts changed in 0.7.0 | Ordinary texts changed in 0.8.0 |
|---|---|---|---|
| `full-1` | 477 of 521 | 18 of 240 | 16 of 240 |
| `fast-1` | 323 of 521 | 14 of 240 | 12 of 240 |

The set is synthetic and includes many rare formats. It measures changes
on a fixed sample. It cannot predict the miss rate on your logs.

## Identity and pinning

Every release carries an identity: its version, its rule table, the hash of its
engine source and the hash of its test corpus. The clients check it before they
send any text, and refuse a worker or a service that does not match.

```python
from caviar_redact import expected_identity

print(expected_identity()["release"], expected_identity()["rules"])
```

```text
0.8.0 redact-v14
```

If you pin this identity in your own configuration, pin it again at **every**
upgrade, including releases that change no rule: it covers the version and the
source. A stale pin is refused with `rules_mismatch`. If you pin the SHA-256 of
the wheel, the npm package or the worker, replace it at every release too: each
one has new hashes. A release that does change the rules says so in the
[changelog](CHANGELOG.md); run your own tests against it before you upgrade.

## Documentation

- [Changelog](CHANGELOG.md)
- [The rules, one by one](docs/RULES.md)
- [Security model and vulnerability reports](docs/SECURITY.md)
- [Socket service](docs/SERVE.md) and [incidents](docs/INCIDENTS.md)
- [Worker protocol](docs/PROTOCOL.md)
- [Node and TypeScript client](node/README.md)
- [Building, testing and qualifying a release](docs/DEVELOPMENT.md)

## License

MIT since 0.5.2; earlier releases stay under AGPL-3.0-only. See
[LICENSE](LICENSE) and the [third-party notices](docs/THIRD-PARTY-NOTICES.md).
