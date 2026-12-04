# l3-rollback-evidence-v0.1 — linked rollback-evidence receipt extension

First slice of the L3-R extension type (`ccs.rollback-evidence/0.1`): a linked
evidence receipt that attests the rollback of a settled execution, bound to the
target receipt by recomputed digest (not by claim), and fail-closed on
"executed rollback without a transaction reference".

Four deterministic cases (same key derivation and JCS/Ed25519 conventions as
the v1.4.0 corpus; separate nonce space):

- `01-rollback-valid` — valid: signature ok, target binding recomputes, tx ref present.
- `02-rollback-unbound` — MUST-FAIL: target_receipt_ref names different bytes.
- `03-rollback-no-tx-ref` — MUST-FAIL (fail-closed): executed rollback claim with no rollback_tx_ref.
- `04-rollback-unresolvable-ref` — added 2026-11-30 (requested by Iman Schrock, Emilia Protocol):
  signature ok, target binding recomputes, **well-formed nonempty** `rollback_tx_ref` that resolves
  to **no provider record**. The offline fixture layer yields `valid` (structure, signature, binding
  and fail-closed checks all pass — the checker has no provider interface). The `indeterminate`
  verdict lives at the provider-resolution layer: when a verifier resolves the reference against the
  provider and finds no record, the rejection reason is **"unresolvable record"** (VAR/1 annex
  vocabulary) — an evidence-completeness outcome, NOT an integrity failure. Cross-run test point:
  implementations must agree that this input is neither `valid` nor a tampering `invalid`.

Verify: `python checkers/independent_checker.py vectors/l3-rollback-evidence-v0.1/`

Design notes: `fusion/ccs-扩展设计-回滚证据与归因标签-20261107` (internal).
CC0 for vectors. Test-only key — not a production trust anchor.

## provider-pins/ (added 2026-12-04, cross-run inputs with Emilia Protocol)

Two Ed25519-signed pinned provider responses, frozen before either side runs —
the cross-run tests inputs, not infrastructure:

- `pin-1-case01-matching-reversal.json` — reference matches `01-rollback-valid`;
  provider record matches the operation and states the reversal completed.
  Expected cross-run outcome: **REVERSED** (confirmed reversal).
- `pin-2-case04-nil-lookup.json` — reference matches `04-rollback-unresolvable-ref`;
  dated lookup with no record. Expected outcome: **INDETERMINATE (not found)**,
  explicit; both cases still pass offline receipt checks.

Each pin ships: provider identifier, lookup request, raw response (canonical
JSON string), SHA-256 of the raw response bytes, capture timestamp, expected
outcome, and an Ed25519 signature over the canonical JSON (JCS) excluding the
signature field. Key derivation is identical to the corpus deterministic seed —
verifiers check pins with the already-published manifest public key, no new
trust anchor. Responses are pinned, never fetched live during the run.
