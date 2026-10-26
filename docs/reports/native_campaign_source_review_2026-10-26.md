# Native E2–E4 source review — 26/10/2026

Parent: `153b979c3bcc30d3cb3c34c9b9a9ab1abda54cee`. User authorized source fixes,
necessary scoped commits, SSH transfer and HPC continuation; no remote push.
Self-review only; no independent reviewer was dispatched.

## Scope

Enable existing built-in E2 pilot/formal and E3/E4 runners with the native
Fabric/Anvil adapter. Propagate loopback endpoints, own the existing policy-v2
Node anchor server in the allocation, and accept actual native process evidence
in Python consumers and Rust E2. Keep gate/receipt/tamper, source/host/catalog,
CUDA/pilot, scheduler budget, workload, fresh-ledger and campaign-coverage guards.
No mock proof or container IDs. No contract, guest, SDK, workload or security
parameter changes. E4 additionally fixes a Path-to-JSON manifest error found by
the end-to-end runner test, and retains current allocation topology per raw row
separately from frozen A/B process provenance in the shard header.

## Verification

- Baseline Python: 105 tests PASS.
- Final Python: `uv run --with pandas --with numpy python -m unittest discover -s scripts -p 'test_*.py'`: 114 tests PASS.
- Rust: `CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=2 cargo test --offline --locked --manifest-path crates/sp1-e2e/Cargo.toml -p sp1-e2e --bin e2_real_benchmark`: 6 tests PASS.
- Native Rust regression first failed using the exact extracted validator/CLI/test;
  then passed after the fix, followed by the actual binary's complete test target.
- Python regressions observed failures for missing native endpoints, rejected
  native E2/E3 evidence, missing lifecycle support, E4 Path serialization, and
  unvalidated E4 native topology. Generated native E2/E3/E4 scripts pass bash -n.
- Negative cases retain missing peer/orderer, changed source/host/hash/owner,
  duplicate PID, endorsement disagreement, divergent ledger and unknown-runtime
  rejection. Partial synthetic data stays nonformal.
- Lifecycle test uses a real sleeping child in place of unavailable Node/EVM
  service, with Fabric setup and Linux /proc observations substituted; it checks
  trusted startup config and cleanup on caller failure, not real HPC anchoring.
- git diff --check PASS. Cargo reported the existing proc-macro-error2 future
  compatibility warning; it did not fail the test target.

## HPC boundary and next eligible transition

Job5955 is the already-submitted CUDA startup probe from parent153b979. Its
source/campaign/input hashes must remain unchanged; no duplicate submission.
At live query17:36:59+07 it was PENDING, ReqNodeNotAvail, with an unguaranteed
2026-10-28T03:04:42 start estimate. Automation continues to monitor5955.
This extension has not run on the cluster. A successful 5955 setup probe does
not prove CUDA proving, native E2/E3/E4 anchoring, or full A/B/campaign completion.

Once5955 is terminal and its evidence reviewed, inspect CUDA proving readiness
and run a bounded native anchor/runtime check for this new committed revision
inside Slurm, then a matching clean-source gate and catalog/preflight/pilot.
Do not start full20sample A/B on the obsolete parent if these source changes
will be used for E3/E4; the existing exact-revision guards must remain effective.
CPU64 calibration5918 (9575.27s proof process, receipt status1) is a budget
observation, not one of the20 formal samples. Review full campaign budget and
CUDA lifecycle before a long allocation. E2 stays480/min×60min×30seed paced;
E3 stays120 paired cells; E4 stays80+270 cells×4epochs. formalComplete=false.

## Exact commit file list

- `crates/sp1-e2e/script/src/bin/e2_real_benchmark.rs`
- `docs/HPC_NATIVE_E1.md`
- `scripts/e2_preflight.py`
- `scripts/e3_analyze.py`
- `scripts/e3_run.py`
- `scripts/e4_analyze.py`
- `scripts/e4_preflight.py`
- `scripts/e4_run.py`
- `scripts/hpc_jobs.py`
- `scripts/hpc_run.py`
- `scripts/native_topology.py`
- `scripts/policy_test_fixtures.py`
- `scripts/test_e4.py`
- `scripts/test_hpc_native.py`
- `docs/reports/native_campaign_source_review_2026-10-26.md`
