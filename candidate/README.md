# Candidate engine

This directory is an experiment. It holds a faster version of the released
engine in [`redact/`](../redact), and an opt-in profile that catches more
secrets. Nothing imports it: the worker, the clients and the release still use
`redact/`.

It is a full copy on purpose. A change in `redact/` changes the qualified
artifacts, which only a release can do. Beside it, the candidate can be tested
and compared without touching them.

## Speed: same output, less time

For `full-1` and `fast-1` the output does not change.
`TestCandidateIsTheReleasedEngine` compares both engines on random texts, in
plain, findings and structured mode.

The released engine reads each text about sixty times, once per literal it
looks for. The candidate reads it once:

- `needles.go`: one pass lists where each row's literals are. A row whose
  literals are absent does not run.
- `lex.go`: small byte scanners replace the regexes that only find the end of a
  value.
- `locate.go`: the regexes of a row are compiled when the row first needs them.
- A text that holds one of the letters `K`, `ſ`, `ı`, `İ` no longer falls back
  to the slow search.

Median time per text on real command outputs, old and new engines interleaved,
on the same machine:

| Text | `fast-1` 0.5.2 | `fast-1` | `full-1` 0.5.2 | `full-1` | `full-2` |
| --- | ---: | ---: | ---: | ---: | ---: |
| about 110 B | 4.0 µs | 0.4 µs | 10.4 µs | 0.4 µs | 1.0 µs |
| about 2 KB | 23.1 µs | 3.4 µs | 84.5 µs | 4.2 µs | 10.5 µs |
| about 8 KB | 75.3 µs | 11.8 µs | 279.6 µs | 16.2 µs | 36.8 µs |
| about 29 KB | 285.1 µs | 39.9 µs | 1002.5 µs | 53.3 µs | 130.8 µs |

Every candidate profile is faster than the released `fast-1`.

## Detection: the profile `full-2`

`full-2` runs the `full-1` table, then more rows on what it left:

- `shapes.go`: about 130 token formats and key containers that the table does
  not know (webhooks, OAuth secrets, password hashes, PGP and PuTTY keys…).
- `named.go`: values that their name says are credentials, for more names
  (`DB_PASS`, `passphrase`, `*_KEY`, `mot de passe`) in more places (PHP and
  Ruby arrays, `define()`, XML, tables, name/value pairs, command flags).
- `guards.go`: what `full-1` masks and `full-2` leaves readable, because it is
  no credential: a value written in code (`Bearer ${token}`), the cursor of a
  list (`nextPageToken`, `continuation_token`), a CSRF token, and a UUID under
  the bare key `secret`, which some tools use as a document handle.

The guard on code asks for a value that is one reference and nothing else, after
an optional `Bearer` or `Basic`. A value with anything beside the reference
(`${PREFIX}-Pass99`), or with a string inside it (`{{ default '…' .token }}`),
stays masked. A cursor or a CSRF token is known by its whole name:
`FACEBOOK_PAGE_TOKEN`, `PAGE_TOKEN` and `CSRF_SECRET_TOKEN` stay masked. The
guard on UUIDs is a trade: a few servers, such as old Keycloak versions, give
UUIDs as client secrets. Under any other name (`client_secret`) they stay
masked.

Results on a blind test set of 521 texts with secrets and 240 ordinary ones.
Another model wrote it without seeing this repository, and nobody read it while
the rules were written. A secret counts as caught when less than half of it
stays readable.

| Profile | Secrets caught | Ordinary texts damaged |
| --- | ---: | ---: |
| `fast-1` | 249 of 521 (48 %) | 18 of 240 |
| `full-1` | 339 of 521 (65 %) | 23 of 240 |
| `full-2` | 475 of 521 (91 %) | 23 of 240 |

The set only gave totals, never a case. Before the guards the totals were 472
caught and 26 damaged. The guards come from counts on real outputs and from the
corpus, and the later fixes from three rounds of code review. On the `redact-v8`
corpus, `full-2` keeps every marker of `full-1` and leaves readable all that a
case says must stay.

On about 62,000 real tool outputs, the profiles write a marker in 669
(`fast-1`), 1,061 (`full-1`) and 1,085 (`full-2`) of them. A program judged the
masked values by their shape. Of the 1,108 markers that `full-1` adds to
`fast-1`, 474 are on code, a UUID or plain words. Of the 259 that the new rows
add to `full-1`, 26 are.

What `full-2` still misses is mostly a bare value with no name beside it, as
`pass show x` prints. The engine cannot tell it from any other word.

## Adopting it

1. Replace the files of `redact/` with these, and delete `released_test.go`.
2. For speed only, release as usual. The source digest changes, so every
   consumer pins the new artifacts and profile digests. The rules version stays
   `redact-v8`.
3. For the detection rows, prefer the next rules version to a third permanent
   profile. They need a contract text, corpus cases and a Python reference, as
   every rules version does. `full-2` exists here to compare the two.
