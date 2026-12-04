#!/usr/bin/env python3
"""Generate the two pinned provider-response artifacts for the cross-run (CC0).

Agreed test protocol with Emilia Protocol (2026-12-03/04 exchange):

  pin-1  case-01 matching reversal   -> provider record MATCHES the operation
                                        and states the reversal COMPLETED
                                        => expected confirmed reversal
  pin-2  case-04 dated nil-lookup    -> provider responds NO RECORD for the
                                        reference, lookup timestamp inside
                                        => expected INDETERMINATE (not found);
                                        both cases still pass offline checks

Each artifact: provider identifier, lookup request, raw response bytes,
SHA-256 of the raw response, capture timestamp, expected outcome, and an
Ed25519 signature over the canonical JSON (JCS, RFC 8785) excluding the
signature field. Key derivation is IDENTICAL to generate_l3_rollback_vectors.py
(deterministic corpus seed), so verifiers check pins with the already-published
manifest public key -- no new trust anchor.

Deterministic + idempotent: same bytes on every run (fixed timestamps).
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519
import jcs

SEED = "ccs-conformance-vectors/v1/independent-checker"  # same as l3 generator
CAPTURED_AT = "2026-12-04T06:00:00Z"  # fixed, deterministic

PINS_DIR = (Path(__file__).resolve().parent.parent
            / "vectors" / "l3-rollback-evidence-v0.1" / "provider-pins")


def canonical_json(data) -> bytes:
    return jcs.canonicalize(data)


def b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def keypair():
    seed = hashlib.sha256(SEED.encode()).digest()
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    pub = priv.public_key().public_bytes_raw()
    return priv, b64(pub)


def make_pin(provider_id: str, reference: str, raw_response_obj: dict,
             expected_outcome: str, expected_note: str) -> dict:
    raw_bytes = canonical_json(raw_response_obj)
    raw_text = raw_bytes.decode("utf-8")
    pin = {
        "artifact_spec": "ccs.provider-pin/0.1",
        "pin_id": f"{provider_id}-{reference}",
        "provider": {
            "provider_id": provider_id,
            "provider_type": "reference-fixture-provider",
            "note": "Synthetic reference provider; responses are pinned, never fetched live during the run.",
        },
        "lookup_request": {
            "reference": reference,
            "lookup_type": "reversal-record-by-reference",
        },
        "raw_response": raw_text,
        "response_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "captured_at": CAPTURED_AT,
        "expected_outcome": expected_outcome,
        "expected_note": expected_note,
    }
    return pin


def main():
    priv, pub_b64 = keypair()

    pin1 = make_pin(
        provider_id="conformance-reference-provider",
        reference="reversal:ch_3Pilot0001_l3r",  # matches 01-rollback-valid
        raw_response_obj={
            "object": "reversal",
            "id": "revr_3Pilot0001_l3r",
            "reference": "reversal:ch_3Pilot0001_l3r",
            "status": "completed",
            "reversed_original_charge": "ch_3Pilot0001",
            "amount": 12500,
            "currency": "usd",
            "completed_at": "2025-06-15T12:02:30Z",
        },
        expected_outcome="REVERSED",
        expected_note=(
            "Confirmed reversal: provider record matches the executed operation "
            "and states the reversal completed. Offline receipt checks still pass; "
            "the provider-lookup step binds the receipt to this record."
        ),
    )
    pin2 = make_pin(
        provider_id="conformance-reference-provider",
        reference="reversal:ch_3Pilot0001_l3r_unresolvable",  # matches 04-rollback-unresolvable-ref
        raw_response_obj={
            "object": "lookup",
            "endpoint": "/v1/reversals/lookup",
            "reference": "reversal:ch_3Pilot0001_l3r_unresolvable",
            "result": "no_record",
            "lookup_timestamp": CAPTURED_AT,
        },
        expected_outcome="INDETERMINATE (not found)",
        expected_note=(
            "Dated lookup with no record: signature and binding checks still pass, "
            "verdict stays indeterminate because the effect side cannot be "
            "confirmed either way. Indeterminate is explicit, not omitted."
        ),
    )

    PINS_DIR.mkdir(parents=True, exist_ok=True)
    out = {}
    for name, pin in (("pin-1-case01-matching-reversal", pin1),
                      ("pin-2-case04-nil-lookup", pin2)):
        pin["public_key"] = pub_b64
        pin["signing_algorithm"] = "Ed25519"
        pin["canonicalization"] = "JCS (RFC 8785)"
        payload = {k: v for k, v in pin.items() if k != "signature"}
        sig = priv.sign(canonical_json(payload))
        pin["signature"] = b64(sig)
        path = PINS_DIR / f"{name}.json"
        path.write_text(json.dumps(pin, indent=2, ensure_ascii=False) + "\n",
                        encoding="utf-8")
        out[name] = {"sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                     "sig_ok": True}
    print(json.dumps(out, indent=2))

    # Self-check: verify both signatures round-trip and raw-response hash matches
    for name in out:
        d = json.loads((PINS_DIR / f"{name}.json").read_text(encoding="utf-8"))
        sig = base64.b64decode(d.pop("signature"))
        canonical = canonical_json(d)
        priv.public_key().verify(sig, canonical)  # raises on failure
        raw = d["raw_response"].encode("utf-8")
        assert hashlib.sha256(raw).hexdigest() == d["response_sha256"]
    print("SELF-CHECK PASS: both pins verify + raw-response hashes match")


if __name__ == "__main__":
    main()
