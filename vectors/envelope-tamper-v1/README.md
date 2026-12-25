# envelope-tamper-v1 — envelope-payload divergence negatives (v1.8.2+ FAIL)

Regression pair for the envelope-payload divergence fix (ccs-verifier v1.8.3,
commit 6649660 / edde0e6). Found 2026-12-25 via single-field tamper probe.

Attack: the Ed25519 signature covers `signed_payload` only, while readers
consume top-level envelope fields. v1.8.1 read PASS on a receipt whose
top-level `integrity.packages` was tampered (312 -> 313) with the signature
intact — a reader comparing a data file against the envelope sha256 would be
judging attacker-chosen bytes with a "valid" receipt.

## Reproduce (requires ccs-verifier >= 1.8.2)

    npx ccs-verifier@1.8.3 vectors/envelope-tamper-v1/envelope-tampered-receipt.json
    -> FAIL, detail.envelope_divergence: ["integrity"]   (exit 1)

    npx ccs-verifier@1.8.3 vectors/envelope-tamper-v1/control-genuine-receipt.json
    -> PASS, envelope_consistent: true                    (exit 0)

On v1.8.1 the tampered file reads PASS — that regression is the point of the
pair. Expected verdicts are pre-registered here; no checker code needed to
replay.

Vocabulary: envelope divergence FAIL = draft-correctover-ccs-12 §1.9 FAIL
(verdict record materially misrepresents signed state).
