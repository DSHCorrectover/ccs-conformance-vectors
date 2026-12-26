# jcs-divergence — canonical JSON cases two implementations may write differently

Requested 2026-12-26 in Fizzl13/x402-doctor#867: 3-5 canonical JSON documents
where two RFC 8785 (JCS) implementations could produce different bytes.
Each case ships the raw wire `input.json`, our `canonical.jcs` output, and
`sha256.txt` = sha256 of our canonical bytes.

Implementation: Python `jcs` package (RFC 8785, ES6 Number::toString per
§3.2.2.2). These digests are what **our** implementation produces; if your
bytes differ on any case, that difference is the result — record it.

| case | input (wire) | our canonical bytes | sha256 (first 16) |
|---|---|---|---|
| nonascii | unsorted keys, CJK+emoji values | UTF-8 raw, no escapes, keys sorted by UTF-16 code units | 82c1a6c57c42aaae |
| bignum | `"n": 9007199254740993` (2^53+1) | `{"n":9007199254740992}` — IEEE-754 double round-trip collapses the last unit | 66c87d9cb3014e05 |
| tiny | `"n": 5e-324` | `{"n":5e-324}` | cf4df7d2834198d2 |
| negzero | `"a": 0, "b": -0.0` | `{"a":0,"b":0}` — both zeros collapse | c82eac97ef55b2f0 |
| keyorder | nested objects, keys in reverse order | recursive lexicographic sort | 35edba784abab118 |

CC0. Digests recomputable: `python3 -c` one-liners in each case's sha256.txt
companion; corpus manifest locks file bytes.
