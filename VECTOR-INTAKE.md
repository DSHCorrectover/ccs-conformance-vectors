# VECTOR-INTAKE — delivering third-party fixtures into the conformance corpus

> For external parties who hold test vectors, fixtures, or record sets they want
> registered in the Correctover conformance corpus (the set behind
> `ccs-conformance-vectors/interop/` and the conformance ledger).
> This page is the standing offer referenced in our public posts and emails:
> delivering here means registration under the terms below, no negotiation step.

## What we register

Any set of **named, pinned inputs with expected verdicts** — negative-control
fixtures, reference-case cells, receiver-reading record sets, cross-tool
divergence cases. One condition: the set must be yours to publish (you authored
it or the author credited here approved delivery).

## Delivery format (pack once, fits first time)

1. **One record per file.** Plain JSON or plain text; no tool-specific binary.
2. **Expected verdicts declared twice**: an `expected` field inside each record
   file (self-describing without the manifest) **and** a per-file expected answer
   in the manifest. If the record shape makes the in-file copy awkward, say so in
   the manifest rather than silently omitting.
3. **A manifest** naming, verbatim:
   - source author (the party credited),
   - the pinned revision your set corresponds to (commit SHA / gist revision),
   - replay credit (who ran it first, if applicable),
   - per-file sha256,
   - per-file expected answer,
   - a hash lock over the files plus the manifest itself,
   - expectations declared **before** the replay run.
4. **Directory name**: lowercase with hyphens, named after the content
   (e.g. `policy-change-records-v0.1`). Filenames inside are free — the hash
   lock binds bytes, not names.
5. **A README.md** with reproduction commands and the pinned revision.

A set arriving in the seven-field manifest shape above needs zero rework —
that shape is ours unchanged.

## Channel

- GitHub: open an issue on this repository (or the INTAKE issue on the
  relevant upstream repo if one exists), or
- Email: the contact on this repository's SECURITY.md.

## What happens on arrival

1. We **replay** your set on our infrastructure (idempotent, double run) and
   check bytes against your manifest hash lock.
2. We register a **ledger row**: credited to you as source, with the replay
   record as the first entry.
3. The row and the registered set are public. We do not publish anything you
   mark as private; tell us and it stays unregistered.

## Standing terms (unchanged across all contributions)

- **Attribution is yours.** Source credit goes to the delivering party in the
  ledger row, listings, and any derived citation. We do not re-author your
  fixtures or their expected verdicts.
- **Zero payment in either direction.** Credit and a public registry row are
  the entire compensation (our public credit model).
- **Honest negatives are first-class.** A vector that exposes a divergence in
  our own verifier is the highest-value delivery: we re-check, the corpus is
  corrected, and you are credited as the discovering party.
- We hold our own published vectors to the same bar (fixed vectors +
  idempotent replay + four anchors), so everything registered is checkable by
  anyone without trusting either of us.

---
Guigui Wang | Correctover
