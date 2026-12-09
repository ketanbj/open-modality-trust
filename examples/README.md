# Runnable modality examples and future handoffs

After installing the core and updated modality checkouts:

```sh
python modalities/openast/examples/workflow.py
python modalities/openatt/examples/workflow.py
make demo-composition
```

The examples use the public SDKs, generated inputs, separate owner permission and
a durable local receipt. Public fixture exporters produce signed synthetic raster
or trace examples without writing private keys. OpenAVT supplies independent
voice demos. A general voice-to-sight-to-touch handoff with composed guarantees is
not implemented; it remains proposed research and must preserve assumptions,
purpose, resource and episode rather than inherit universal trust.

The opt-in composition demo uses the v2 OpenAST/OpenATT adapters, real generated
QR encode/decode and a generated force trace. It rejects a missing leg, commits
one conjunction receipt and rejects replay. The [profile](../spec/composition-profile.md)
retains separate modality guarantees and owner permission. It is a local synthetic
example, not physical association, consent or an actuator.
