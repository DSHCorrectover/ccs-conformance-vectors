# x402-payto-custody-verdicts-v0.1

Live-captured signed decision receipts from **BaseGuard402** (x402 pre-payment payee guard), demonstrating
the payTo chain-of-custody check class: an EIP-7702 delegated EOA is `refused` under
`disallow_mutable_payto_custody` unless the delegate is pinned via `allowed_custody_targets`.

| Vector | Decision | Distinctive field |
|---|---|---|
| t1-verdict.json | refused | `pay_to_custody.kind = eip7702_delegated`, `is_mutable_custody = true` |
| t2-verdict.json | allowed | same wallet, delegate pinned in `allowed_custody_targets` |

## Third-party replay (no Correctover software required)

1. Re-run the trial endpoint exactly as documented upstream (coinbase/agentkit #1748, comment 8026316797):
   `POST https://x402.baseguard402.xyz/api/v1/trial` with
   `{"tool":"x402_verify","policy":{"policy_id":"custody-demo-v1","require_verified_payto":true,"disallow_mutable_payto_custody":true}}`
   (+ `allowed_custody_targets: ["0x7702cb554e6bfb442cb743a7df23154544a7176c"]` for t2).
2. Fetch the signing key: `GET https://x402.baseguard402.xyz/.well-known/x402-decision-key.json`
   and check `signer_public_key` equals the receipt's `signer_public_key` (b26ba3d2a5c14b6f5cf2ab25e3fe6212f32eb25e0bda946a48182accda7a8374).
3. Canonicalize `decision_receipt.payload` per JCS (RFC 8785), SHA-256 must equal `payload_digest`
   (t1 captured: 821a762a33fc5d7cee1620bdbb9ac7bcf4d48db5518e6a19a2c203e079660589), then verify the
   Ed25519 signature over the canonical bytes (RFC 8032). Independent verification on 2026-12-24: PASS.

Attribution: implementer = BaseGuard402 (mirkoleesch-ai). Captured and signature-verified independently by
Correctover 2026-12-24; pinned into this corpus as a fixed replay vector pair with implementer attribution.
