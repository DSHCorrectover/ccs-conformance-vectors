# genuine-allow-v0.1 — genuine ALLOW example (corpus-key-signed receipt, external pin)

Response to Roel Schuurkes' 12-24 review of the eight-case receipts: case 2 originally
pinned a forged receipt to its own key, which demonstrates the mechanics of pin-matching
but violates the key-anchoring doctrine (the pin must never be the key the record carries).
This vector is the proper ALLOW example.

- `dataset-receipt-ccs.json`: genuine watchlist dataset receipt signed by the corpus Ed25519
  key (issued by rng-prospector/scripts/build-watchlist-dataset.mjs, same key lineage as
  sign-report.mjs; originally published 2026-10, re-signed 12-18 per ARSENAL).
- Pin (caller-side, from this README/channel, never from the record):
  `sha256:34b64b122ae754d371760b3fd18ddff2`

Reproduce:
    npx ccs-verifier@1.8.1 --pin sha256:34b64b122ae754d371760b3fd18ddff2 vectors/genuine-allow-v0.1/dataset-receipt-ccs.json
    → PASS (pinned:true, key_fp matches)

Vocabulary: pinned PASS = ACCEPTED (draft-correctover-ccs-12 §1.9).
The forged-self-pinned run is retained in the receipts doc as an appendix note only —
a receipt pinned to its own embedded key proves the pin mechanics, never trust.
