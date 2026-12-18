# key-anchoring-v0.1 — caller-pinned trust anchor negative control

Absorbed 2026-12-18 from a live negative control (x402 #4127, comment 7814062849,
SYCEE/sycee-verify 0.3.7 class failure): a record can be internally consistent and still
misreport who signed it — the pin must be checked against the key the VERIFIER holds,
never the key the record carries.

`forged-self-consistent-receipt.json`: attacker-crafted Ed25519 receipt (test key, not a
trust anchor) that is fully self-consistent — signature valid over its own payload with
its own embedded key and matching embedded fingerprint.

Expected outcomes under ccs-verifier (npm 1.8.1 / PyPI 1.8.2, `--pin` semantics):

- unpinned:  `PASS-UNPINNED` — self-consistent only, never a bare pass
- pinned to the corpus manifest key (`sha256:34b64b122ae754d371760b3fd18ddff2`):
  `FAIL` with `anchor_match: false`

Reproduce:
    npx ccs-verifier@1.8.1 verify vectors/key-anchoring-v0.1/forged-self-consistent-receipt.json
    npx ccs-verifier@1.8.1 verify --pin sha256:34b64b122ae754d371760b3fd18ddff2 vectors/key-anchoring-v0.1/forged-self-consistent-receipt.json

Vocabulary: PASS-UNPINNED = VERIFIED, pinned PASS = ACCEPTED (draft-correctover-ccs-12 §1.9).
CC0 for fixtures. Test-only key — not a production trust anchor.
