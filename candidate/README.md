# Candidate engine

This directory is an experiment. It holds a faster version of the released
engine in [`redact/`](../redact). Nothing imports it: the worker, the clients
and the release still use `redact/`.

It is a full copy on purpose. A change in `redact/` changes the qualified
artifacts, which only a release can do. Beside it, the candidate can be tested
and compared without touching them.

## What changes

The output does not. `TestCandidateIsTheReleasedEngine` compares both engines
on random texts, for `full-1` and `fast-1`, in plain, findings and structured
mode.

The released engine reads each text about sixty times, once per literal it
looks for. The candidate reads it once:

- `needles.go`: one pass lists where each row's literals are. A row whose
  literals are absent does not run.
- `lex.go`: small byte scanners replace the regexes that only find the end of a
  value.
- `locate.go`: the regexes of a row are compiled when the row first needs them.
- A text that holds one of the letters `K`, `ſ`, `ı`, `İ` no longer falls back
  to the slow search.

## Speed

Median time per text on real command outputs, old and new engines interleaved,
on the same machine:

| Text | `fast-1` 0.5.2 | `fast-1` candidate | `full-1` 0.5.2 | `full-1` candidate |
| --- | ---: | ---: | ---: | ---: |
| about 120 B | 3.9 µs | 0.3 µs | 10.3 µs | 0.4 µs |
| about 2 KB | 23.3 µs | 3.3 µs | 82.3 µs | 4.3 µs |
| about 8 KB | 71.7 µs | 11.2 µs | 278.6 µs | 16.3 µs |
| about 28 KB | 273.8 µs | 39.1 µs | 950.8 µs | 51.2 µs |

The candidate's `full-1` is faster than the released `fast-1`.

## Adopting it

1. Replace the files of `redact/` with these, and delete
   `released_test.go`.
2. Release as usual. The source digest changes, so every consumer pins the new
   artifacts and profile digests. The rules version stays `redact-v8`.
