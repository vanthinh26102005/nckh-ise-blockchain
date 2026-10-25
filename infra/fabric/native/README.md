# Native topology diagnostic

Runs the existing EPCIS chaincode without Docker: three Fabric 2.5.16 Raft
orderers, two TLS peers/two organizations, one TLS chaincode service per peer,
the existing Go Gateway, and Anvil 1.8.6. All listeners use loopback and distinct
unprivileged ports. No system service, user namespace or `/etc/hosts` edit.

`scripts/hpc_native_diagnostic.sbatch` stages a private source snapshot, verifies
its manifest, installs checksum-pinned release binaries in datastore, then runs
`scripts/native_stack.py`. Submit only after reviewing the selected source,
hashes and allocation parameters. It requires `NATIVE_CAMPAIGN` containing
`source/` and `source/SHA256SUMS`; it is not a formal `hpc_jobs.py` phase.

The diagnostic builds/tests the existing Go modules with `-mod=readonly`, creates
new identities/channel/ledgers, commits the chaincode with
`AND('Org1MSP.peer','Org2MSP.peer')`, submits a synthetic 86-byte event via Gateway,
reads it through Gateway and both peers, and checks duplicate rejection. Anvil
mines a separate transaction containing that event digest, with receipt and
transaction input verified. This is **not an SP1 proof or verifier-contract
receipt** and `formalComplete` stays false.

Processes are started as children of the diagnostic and stopped on normal exit
or handled errors. Runtime directories/logs/ledgers remain for review; the script
refuses an existing runtime directory. Slurm owns final allocation cleanup.
`runtime/result.json` contains public diagnostic metadata; `organizations/` and
logs can contain private keys and must remain outside Git. Never export the
whole runtime as a public evidence bundle.

Existing Docker startup remains the default. Native chaincode startup requires
all four variables: `CHAINCODE_SERVER_ADDRESS`, `CHAINCODE_ID`,
`CHAINCODE_TLS_CERT`, `CHAINCODE_TLS_KEY`. Partial settings fail closed.

Tests: `go test ./...` in `infra/fabric/chaincode/e2epcis`, and
`python3 -m unittest discover -s scripts -p test_native_stack.py` at repo root.
The formal topology validator and campaign generator remain unchanged.

See [implementation and job evidence](../../../docs/reports/native_hpc_implementation_2026-10-25.md).
