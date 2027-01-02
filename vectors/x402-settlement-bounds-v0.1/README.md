# x402-settlement-bounds-v0.1

Two-branch settlement-verdict fixture pair from **biubrave/x402-settlement-verifier** (x402 settlement
verification, registered under [VECTOR-INTAKE](../../VECTOR-INTAKE.md)). One finalized Circle USDC transfer
on Base Sepolia (`eip155:84532`, tx `0x6bfdb419…36eec`, block 76304540, finalized height 76305407), verified
at two depths:

| Fixture | Branch | Distinctive field |
|---|---|---|
| `biu-v0.1.0-settled-bound-by-authorization` | `settled` | EIP-3009 `AuthorizationUsed` event (logIndex 0x24) binds nonce + authorizer to the transfer (Transfer logIndex 0x25) |
| `biu-v0.1.0-settled-bound-by-amount-only` | `settled` | amount-only match, self-declares the weaker claim strength |

Same transaction, same `settled` verdict, different strength of claim — the pair is a natural
cross-verifier divergence baseline (a verifier that cannot distinguish the two depths will
report them identically; one that can, gains the `boundBy` signal).

## Reproduction (no Correctover software required)

**Offline, stdlib-only** (rebuilds both branch verdicts from the fixture's embedded `rpcSnapshot` logs;
zero network, zero dependencies):

```sh
python3 replay_stdlib.py conformance-v0.1.0.json
```

Expected: exit 0, 8/8 provenance self-consistency PASS, both branches MATCH against the fixture's
declared `expectedOutcome`, double-run byte-identical. Reference run digest:
`0c011684bf1a89ca4eeabcd692dc4c1237a9471b1d6a9f47cbb5bd9dd9c9689a`.

**Online, upstream canonical free API** (per the upstream comment of 2026-12-31 on
[biubrave/x402-settlement-verifier#5](https://github.com/biubrave/x402-settlement-verifier/issues/5);
the earlier `api.444.loc.cc` host we used on 2026-12-31 is superseded):
`POST https://api.usebiu.com/v1/x402/verify` with each fixture's `input.expected` flattened and
`input.transaction` added. Replay 2027-01-02 (10:39 UTC, single machine, `curl`, HTTP 200 on both):
`verdict: "settled"`, `boundBy` `authorization` / `amount-only` as declared, `facilitatorClaimContradicted: false`,
`evidence.logIndex 0x25`, `amount 1000`, `from`/`to` as declared. Two limits read from the response, not
assumed: the HTTP evidence does not carry `authorizationUsedLogIndex` (the fixture's `0x24` is not
observable through this endpoint), and `evidence.finalizedHeight` is the live finalized head
(`79816239` at replay time), not the fixture's snapshot value `76305407`. `fundsMoved: false` on both
calls describes the verification call (no funds moved by the API), per the upstream field-semantics note.

## Pinned revision

- Fixture: `conformance-v0.1.0.json`, SHA-256
  `738881222a8f34b146138180c7827c14208c047417430b6d228a4e8bc19c5972`
  (matches the value declared by the upstream implementer byte-for-byte).
- Upstream repo main HEAD at intake: `2656c54963a9` (2026-12-31T15:49:59Z).
- **Anchor note (recorded verbatim, not silently repaired)**: the upstream acceptance comment cites
  tag `v0.1.0` (commit `e6262340fae2`) for the fixture blob URL; that tag's tree does not contain the
  `fixtures/` directory. The SHA-256 above is the authoritative anchor; the discrepancy is an upstream
  anchor flaw we surfaced during intake verification.

## Attribution

Source author and implementer: **biubrave** (credited as implementer per their acceptance on the
replay issue, 2027-01-01). Fixtures and expected verdicts are theirs; we do not re-author either.
Independent replay by Correctover 2027-01-01 (offline stdlib double-run byte-identical; online API
channel previously verified 2026-12-31, 2/2 match). Zero payment in either direction per the
intake standing terms.
