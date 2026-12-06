+++
title = "Benchmarks and CI health"
description = "Streaming PAR2, DirectUnpack, and coordinator callback latency across CI commits and platforms, with regression and broken-test alerts."
eyebrow = "Telemetry and verification"
lede = "Every main-branch build runs real streaming PAR2 and DirectUnpack scenarios against a local NNTP fixture and records coordinator callback latency, repair handoffs, and runner leg health."
generated = "benchmarks"
wide = true
+++

This dashboard tracks the automated streaming PAR2 suite in `tests/functional/dupefallback/streaming_par_test.py` across Linux x86\_64, Linux ARM64, and macOS runners.

Two scenario groups appear side by side so maintainers never mistake an intentional policy guard for a broken repair path:

- **Repair paths** (`ram_part40`, `live_fallback`, and `live_off`) inject missing volume articles and require `SUCCESS/UNPACK`, byte-exact `payload.bin` SHA-256 verification, and matching slice counts in `Repair summary`.
- **Policy guards** (`manual` with `ParCheck=manual`, and `repair_off` with `ParRepair=no`) verify that turning automatic repair off leaves damaged volumes untouched on disk (`WARNING/DAMAGED` or `WARNING/REPAIRABLE`).

To surface subtle hangs and drastic slowdowns early, the collector flags three classes of anomalies against a rolling prior-run median baseline:

- **Broken or incomplete test runs**: any failed runner leg, missing artifact, failed scenario assertion, or non-quiescent callback histogram triggers a failure banner; cancelled legs trigger a warning banner.
- **Drift warning**: latest headline `p99` coordinator callback latency exceeds the prior median by more than 35% and more than 0.5 ms.
- **Drastic regression**: latest headline `p99` exceeds the prior median by more than 75% and more than 2.0 ms, or exceeds the 250 ms debug-build ceiling.
