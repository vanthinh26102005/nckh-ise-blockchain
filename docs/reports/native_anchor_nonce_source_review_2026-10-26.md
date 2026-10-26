# Native anchor nonce recovery source review — 2026-10-26

Parent: `dfb7b7aa286a7343cd8ab7664033d9b4641ed81e`.

The HTTP anchor server uses ethers 6.16.0 `NonceManager`. Its `sendTransaction` reserves a nonce before the JSON-RPC signer estimates gas. A rejected contract call therefore increments the local nonce without broadcasting a transaction. The next valid request is submitted with a nonce gap and does not mine.

A local Anvil 1.8.6 regression reproduced this before the fix: the invalid aggregate request returned 422, then the next valid hash transaction timed out after 10 seconds (`Valid hash transaction after rejected /e3/anchor failed`). Inputs were synthetic, with deliberately invalid proof bytes. This was not SP1 proof generation or HPC measurement.

The fix estimates gas before calling the managed signer, then supplies that estimate as `gasLimit`. Gas estimation still happens once per request; a deterministic estimation failure does not reserve a nonce. All four transaction paths use the same helper: leaf anchoring, aggregate anchoring, hash anchoring, and adapted-token minting. Policy/key validation, Solidity, SP1 guests/SDK, workload and receipt validation are unchanged. Ambiguous RPC failures after broadcast remain outside this fix; never blindly resend those transactions.

The regression now exercises a contract rejection at each of the four endpoints and mines a fresh valid hash transaction after each rejection. Fetches and child cleanup are bounded, including failure cases. The isolated local Anvil/server processes were stopped and ports 19545/19546 were confirmed free afterward.

Validation:

- Local real Anvil HTTP regression: PASS for all four rejection/recovery paths. Positive hash receipts contain mined events. No valid SP1 proof was created or replayed locally.
- `npm test --prefix contracts`: PASS (policy manifest, ABI, fixture consistency and Solidity compilation).
- `node --check` on both changed JavaScript files: PASS.
- Python suite: 114 tests PASS.
- `git diff --check`: PASS before commit.
- Local evidence: `results/hpc-readiness/2026-10-26/native-anchor-nonce-local/`.

Exactly three files are intended for this commit:

1. `contracts/test/anvil_sp1_anchor_server.mjs`
2. `contracts/test/anvil_policy_server_test.mjs`
3. `docs/reports/native_anchor_nonce_source_review_2026-10-26.md`

Self-reviewed against the dependency's actual nonce/estimate call order and all four HTTP callers. No independent reviewer or subagent was used. The previously staged dfb7b7a diagnostic must be superseded with the new pinned revision before submission. Its replay guard must continue to pin the proved guests, SDK, Solidity and policy decoder; the HTTP server is the integration component being changed and tested. Job 5955 remains on parent 153b979 and must not be changed.

`formalComplete=false`: matching-revision runtime/gate/catalog and full E1–E4 campaigns remain required.
