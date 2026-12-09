# Measured local benchmarks and future scope

See the [evidence index](../research/README.md) and each modality's
`docs/benchmarks/README.md` for measured counts, exact commands, raw reports,
source-hash checks and negative results. OpenAST measures generated QR rasters;
OpenATT measures generated force traces. Policy cases enter after modality parsing;
the end-to-end demos exercise the combined path. The typed-policy control matches
serial decisions. No superiority over equally expressive authorization is shown.

The [v2 conjunction experiment](../scripts/benchmark_composition.py) preregisters
20 serial cases across actual single-sight v1, isolated naive aggregation,
independent typed authorization, and actual context-bound v2. It records decisions,
reasons, verifier latency, generated evidence acquisition counts and receipts.
The typed reference independently checks exact stored context and owner scope;
its serial state is in memory, so only the gateway modes measure durable receipts.
Separate schedules inject expiry, revocation and policy changes after appraisal,
partial-write rollback/retry and eight concurrent attempts. Agreement with the
typed control is required; it does not establish novelty.

Run from the umbrella root after installation:

```sh
make benchmark-composition COMPOSITION_OUT=output/composition/new-report.json
```

Reports require a fresh path under ignored `output/` and include environment and
source hashes. No recorded report or manuscript is overwritten. Acquisition counts
refer to synthetic signed response artifacts, not physical sensor reads; verifier
latency excludes acquisition. The child comparison scripts separately measure QR
size/raster processing and generated trace size/appraisal. No hardware or remote
effect is measured. The source matrix is executable with the regular core tests.

Future work measures physical channels, unsupported-guarantee acceptance,
unauthorized participating-backend effects, leaks across all enabled agent outputs,
benign completion, interventions, exchanges and delay. Use paired tasks, held-out
attacks, strong IFC/authorization controls and explicit effect semantics. Transport
failure alone is not a successful authorization defense.
