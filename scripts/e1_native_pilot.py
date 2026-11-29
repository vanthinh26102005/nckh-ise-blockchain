#!/usr/bin/env python3
"""Two-lot native CUDA/Anvil diagnostic, deliberately outside formal campaign acceptance."""
import argparse
import fcntl
import json
import math
import os
from pathlib import Path
import signal
import socket

from e4_preflight import validate_receipt
from native_stack import (ADMIN_PORTS, CC_PORTS, ORDERER_PORTS, PEER_PORTS,
                          Diagnostic, check_ports, create_runtime, require_allocation)


def public_result(fixture, receipt):
    validate_receipt(receipt)
    for field in ("tamperedAggregateProofRejected", "tamperedAggregateValuesRejected"):
        if receipt.get(field) is not True:
            raise ValueError(f"missing {field}")
    for field in ("epochId", "oldNullifierRoot", "newNullifierRoot", "certificateRoot",
                  "polygonCommitment", "leafVKeyDigest", "aggregateVKeyDigest", "programVKey"):
        expected = fixture.get("vkey" if field == "programVKey" else field)
        if str(expected).lower() != str(receipt.get(field)).lower():
            raise ValueError(f"receipt {field} differs from pilot proof")
    if (fixture.get("tamperedChildRejected") is not True or fixture.get("fabricEventsReadback") != 16
            or str(receipt.get("lotCount")) != "2" or str(receipt.get("eventCount")) != "16"):
        raise ValueError("pilot requires two authenticated lots, sixteen events and tampered-child rejection")
    leaves, aggregate = fixture.get("leafProofPhases"), fixture.get("aggregateProofPhases")
    if not isinstance(leaves, list) or len(leaves) != 2 or not isinstance(aggregate, dict):
        raise ValueError("pilot requires timings for two leaves and aggregate")
    for phase in [*leaves, aggregate]:
        for field in ("preparationMs", "sdkProveMs", "verifyAndPublicValuesMs"):
            value = phase.get(field)
            if not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
                raise ValueError(f"invalid phase duration {field}")
    return dict(evidenceClass="native-aggregate-pilot", formalComplete=False, cpuCudaABComplete=False,
                sourceRevision=fixture["sourceRevision"], sourceDirty=True, proofGenerated=True,
                sp1AnchorRun=True, fabricEventsReadback=16, tamperedChildRejected=True,
                leafProofPhases=leaves, aggregateProofPhases=aggregate, groth16WrappingMs=None,
                receipt=receipt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--tools", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    args = parser.parse_args()
    require_allocation()
    if socket.gethostname() != "h200node01":
        parser.error("pilot is pinned to h200node01")
    os.umask(0o077)
    # Raise through finally so allocation termination also stops owned process groups.
    def terminate(*_):
        raise SystemExit(143)
    signal.signal(signal.SIGTERM, terminate)
    with open("/tmp/eudr-hpc-topology.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        runtime = args.run / "native-runtime"
        create_runtime(runtime)
        check_ports([*ORDERER_PORTS, *ADMIN_PORTS, *PEER_PORTS, *CC_PORTS,
                     17061, 19061, 19441, 19442, 19443, 19451, 19452, 18080, 18545])
        stack = Diagnostic(args.repo.resolve(), runtime.resolve(), args.tools.resolve())
        result = dict(evidenceClass="native-aggregate-pilot", formalComplete=False,
                      jobId=os.environ["SLURM_JOB_ID"], computeHost=socket.gethostname(), exitCode=1)
        try:
            topology = stack.execute()
            (args.run / "output/native-topology.json").write_text(json.dumps(topology, indent=2) + "\n")
            stack.stage = "two-lot-cuda-proof"
            print("E1_NATIVE_STAGE " + stack.stage, flush=True)
            stack.start("proof-pilot", [args.binary.resolve()], {"EUDR_RUN_ROOT": str(args.run.resolve())})
            _, process, log = stack.children[-1]
            if process.wait(timeout=5400) != 0:
                raise RuntimeError("CUDA aggregate pilot failed; inspect private proof-pilot log")
            stack.children.pop()
            log.close()
            stack.alive()
            stack.stage = "sp1-verifier-contract"
            print("E1_NATIVE_STAGE " + stack.stage, flush=True)
            stack.run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=args.repo / "contracts")
            raw = stack.run(["node", "test/anvil_e3_smoke.mjs"], cwd=args.repo / "contracts", env=dict(
                ANVIL_RPC="http://127.0.0.1:18545", POLICY_MANIFEST=str(args.run / "output/pilot-policy.json"),
                E3_FIXTURE=str(args.run / "private/aggregate-proof.json")))
            receipt = json.loads(raw)
            (args.run / "output/aggregate-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
            fixture = json.loads((args.run / "private/aggregate-proof.json").read_text())
            result.update(public_result(fixture, receipt), exitCode=0, stage="completed")
        except BaseException as error:
            result.update(stage=stack.stage, error=str(error))
            raise
        finally:
            try:
                stack.stop()
            finally:
                (args.run / "output/pilot-result.json").write_text(json.dumps(result, indent=2) + "\n")
                print("E1_NATIVE_PILOT_RESULT " + json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
