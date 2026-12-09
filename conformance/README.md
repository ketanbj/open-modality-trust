# Executable local conformance

The shared `core/tests` exercises exact principal/action/resource/purpose/argument
binding, malformed encoding, signer-role/modality separation, replay after restart,
revocation before and after registration, concurrent duplicates, rollback and
unsupported guarantee promotion. Independent modality tests cover actual image
and force-trace parsers, signed public fixtures and local signal assumptions.

```sh
python -m pytest core/tests modalities/openast/tests modalities/openatt/tests
```

`core/tests/test_composition.py` adds the opt-in v2 sight AND tactile profile:
valid completion, missing slots, complete challenge-set binding, cross-interaction
splicing (including equal interaction strings), every action field, audience,
profile downgrade, wrong modality/issuer, expiry, issuer/grant/policy changes after
appraisal, durable late revocation, restart replay, all-write rollback and eight
concurrent duplicates. It also checks v1 compatibility, separate grant domains,
immutable input snapshots, disjoint trust roots and modality-indexed guarantees.

Benchmark runners add serial policy controls and selected concurrency schedules.
General composition, selective acquisition and full agent-output IFC remain
proposed research. Workspace structure is checked separately by
`scripts/check_workspace.py`; passing it is not protocol validation.
