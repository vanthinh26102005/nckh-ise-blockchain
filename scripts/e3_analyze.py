#!/usr/bin/env python3
"""Strict paired E3 summary; never turns partial/pilot runs into paper claims."""
import argparse
import hashlib
import itertools
import json
import math
import re
import random
import statistics
from collections import defaultdict
from pathlib import Path

from e3_run import MODES, mode_order
from e3_e4_pacing import validate_offer_trace
from e4_preflight import validate_receipt, validate_receipt_chain, validate_topology_record


FULL_SEEDS = 30
# Declared 2026-11-30 deadline amendment: seeds 0..9 of the predefined 30 seeds, with
# measured prover saturation kept as a terminal outcome (shipments anchored inside the
# paced window) instead of being dropped.
AMENDED_SEEDS = 10
PROTOCOLS = {"full": FULL_SEEDS, "amended-10seed": AMENDED_SEEDS}
PAIRED_METRICS = ("throughput_lots_min", "completion_fraction", "gas_per_shipment",
                  "onchain_bytes_per_shipment", "prover_service_s_per_shipment")


def percentile(values, fraction):
    values = sorted(values)
    if not values:
        return None
    position = fraction * (len(values) - 1)
    lower = int(position)
    upper = min(lower + 1, len(values) - 1)
    return values[lower] + (values[upper] - values[lower]) * (position - lower)


def bootstrap_mean_ci(values, seed=0):
    rng = random.Random(seed)
    means = [statistics.fmean(rng.choices(values, k=len(values))) for _ in range(10_000)]
    return [percentile(means, 0.025), percentile(means, 0.975)]


def wilcoxon_exact(left, right):
    differences = [a - b for a, b in zip(left, right) if a != b]
    if not differences:
        return 1.0
    magnitudes = sorted((abs(d), index) for index, d in enumerate(differences))
    doubled_ranks = [0] * len(differences)
    cursor = 0
    while cursor < len(magnitudes):
        end = cursor + 1
        while end < len(magnitudes) and magnitudes[end][0] == magnitudes[cursor][0]:
            end += 1
        rank2 = (cursor + 1) + end
        for _, index in magnitudes[cursor:end]:
            doubled_ranks[index] = rank2
        cursor = end
    observed = sum(rank for rank, diff in zip(doubled_ranks, differences) if diff > 0)
    total = sum(doubled_ranks)
    distance = min(observed, total - observed)
    distribution = {0: 1}
    for rank in doubled_ranks:
        next_distribution = distribution.copy()
        for subtotal, count in distribution.items():
            next_distribution[subtotal + rank] = next_distribution.get(subtotal + rank, 0) + count
        distribution = next_distribution
    return sum(count for subtotal, count in distribution.items()
               if min(subtotal, total - subtotal) <= distance) / (2 ** len(differences))


def cliffs_delta(left, right):
    return sum((a > b) - (a < b) for a in left for b in right) / (len(left) * len(right))


def metrics(measured, mode):
    seconds = measured["elapsed_s"]
    shipments = measured["committed_shipments"]
    if seconds <= 0 or shipments <= 0:
        raise ValueError("completed E3 run has no elapsed time or shipments")
    audit = measured.get("audit_samples", [])
    calldata = measured.get("calldata_samples", [])
    gas = measured.get("gas_samples", [])
    if not isinstance(seconds, (int, float)) or not math.isfinite(seconds) or seconds < 3600:
        raise ValueError("completed E3 elapsed time must cover 3600 paced seconds")
    for values in (audit, calldata, gas):
        if any(isinstance(value,bool) or not isinstance(value,(int,float)) or not math.isfinite(value) or value < 0 for value in values):
            raise ValueError("E3 metrics must be finite nonnegative measurements")
    if mode != "fabric-only" and (len(calldata) != len(measured.get("transactions", [])) or len(gas) != len(measured.get("transactions", []))):
        raise ValueError("missing measured E3 gas/calldata samples")
    if mode != "fabric-only":
        for receipt, gas_value, calldata_value in zip(measured['transactions'], gas, calldata):
            if str(receipt.get('gasUsed', '')) != str(int(gas_value)) or gas_value != int(gas_value):
                raise ValueError('E3 gas sample disagrees with receipt')
            if type(receipt.get('calldataBytes')) is not int or calldata_value != receipt['calldataBytes']:
                raise ValueError('E3 calldata sample disagrees with receipt')
    proving = [value for name in ("leaf_samples", "aggregate_samples") for value in measured.get(name, [])]
    if any(isinstance(value,bool) or not isinstance(value,(int,float)) or not math.isfinite(value) or value < 0 for value in proving):
        raise ValueError("E3 proving samples must be finite nonnegative measurements")
    offered = measured.get("offered_shipments")
    return {
        "throughput_lots_min": shipments * 60 / seconds,
        "completion_fraction": shipments / offered if isinstance(offered, int) and offered > 0 else None,
        "prover_service_s_per_shipment": sum(proving) / 1000 / shipments if proving else None,
        "throughput_events_s": measured["committed_events"] / seconds,
        "audit_p25_ms": percentile(audit, 0.25),
        "audit_p50_ms": percentile(audit, 0.5),
        "audit_p75_ms": percentile(audit, 0.75),
        "audit_p95_ms": percentile(audit, 0.95),
        "audit_p99_ms": percentile(audit, 0.99),
        "onchain_bytes_per_shipment": None if mode == "fabric-only" else sum(calldata) / shipments,
        "gas_per_shipment": None if mode == "fabric-only" else sum(gas) / shipments,
    }


def analyze(records, allow_partial=False, *, policy_manifest_bytes=None, protocol="full"):
    if protocol not in PROTOCOLS:
        raise ValueError(f"unknown E3 protocol {protocol!r}")
    n_seeds = PROTOCOLS[protocol]
    amended = protocol != "full"
    measured_statuses = ("ok", "saturated") if amended else ("ok",)
    catalog = json.loads(policy_manifest_bytes) if policy_manifest_bytes is not None else None
    if catalog is not None and (not isinstance(catalog, dict) or catalog.get('protocolVersion') != 2
                                or not isinstance(catalog.get('workloads'), list)):
        raise ValueError('invalid trusted E3 catalog')
    catalog_digest = hashlib.sha256(policy_manifest_bytes).hexdigest() if catalog is not None else None
    by_mode = defaultdict(dict)
    statuses = defaultdict(int)
    commits = set()
    gates = set()
    provers = set()
    registry_manifests = set()
    historical = False
    hardware = set()
    isolation_namespaces=set()
    isolation_paths=set()
    for record in records:
        if record.get("validationKind") == "local-smoke" or record.get("measurement", {}).get("validationKind") == "local-smoke":
            raise ValueError("local E3 smoke is not formal evidence; use e3_local_analyze.py")
        mode, seed = record["mode"], record["seed"]
        if record.get("protocolVersion") != 2:
            if not allow_partial:
                raise ValueError("formal E3 requires policy-v2 records; historical records remain pilot only")
            historical = True
        else:
            if not re.fullmatch(r"[0-9a-f]{64}", record.get("registry_manifest_sha256", "")) or not record.get("acceptedPolicies"):
                raise ValueError("E3 policy-v2 requires trusted registry manifest")
            registry_manifests.add(record["registry_manifest_sha256"])
            hardware.add(json.dumps(record.get("hardware"), sort_keys=True))
            software = record.get('software', {})
            topology = record.get('topologyEvidence', {})
            if topology:
                validate_topology_record(topology, record.get('git_commit'), record.get('hardware', {}).get('hostname'))
            if topology.get('runtime') == 'native':
                if software.get('fabric_processes') != topology['fabricProcesses']:
                    raise ValueError('E3 native process provenance differs from the observed topology')
            elif not software.get('fabric_images'):
                raise ValueError('E3 requires Fabric image or native process provenance')
            if any(not software.get(key) for key in ('sp1_version', 'anvil_version')):
                raise ValueError('E3 requires SP1/Anvil version provenance')
            if record.get("mode_order") != list(mode_order(seed)) and record.get("mode_order") != mode_order(seed):
                raise ValueError("E3 requires seeded counterbalanced mode order")
            if record.get("mode_order_index") != mode_order(seed).index(mode):
                raise ValueError("E3 mode order index disagrees with seeded schedule")
            if any(not record.get("hardware", {}).get(key) for key in ("hostname", "cpu_model", "cpu_logical", "ram_bytes", "gpu_model_driver", "cuda_toolkit", "os")):
                raise ValueError("E3 requires complete hardware metadata")
            isolation=record.get("ledgerIsolation",{})
            if (isolation.get("protocolVersion")!=2 or isolation.get("freshLedger") is not True
                    or isolation.get("sourceRevision")!=record.get("git_commit") or isolation.get("seed")!=seed
                    or isolation.get("mode")!=mode or isolation.get("computeHost")!=record["hardware"]["hostname"]
                    or isolation.get("order")!=mode_order(seed).index(mode)
                    or not isinstance(isolation.get("namespace"),str) or not isolation["namespace"]
                    or not isinstance(isolation.get("runtimePath"),str) or not Path(isolation["runtimePath"]).is_absolute()):
                raise ValueError("E3 requires fresh ledgerIsolation bound to source/mode/seed/host/order")
            if isolation["namespace"] in isolation_namespaces or isolation["runtimePath"] in isolation_paths:
                raise ValueError("E3 paired cells reused a ledger namespace or runtime path")
            isolation_namespaces.add(isolation["namespace"]);isolation_paths.add(isolation["runtimePath"])
        if mode not in MODES or not isinstance(seed, int) or not 0 <= seed < n_seeds:
            raise ValueError(f"unknown mode or seed outside 0..{n_seeds - 1} for protocol {protocol}")
        if seed in by_mode[mode]:
            raise ValueError(f"duplicate E3 {mode} seed {seed}")
        if (record["np"], record["lambda_events_per_min"], record["duration_min"],
                record["shipment"], record["epochs_target"]) != (125, 480, 60, 64, 60):
            raise ValueError("E3 workload does not match the fixed formal design")
        by_mode[mode][seed] = record
        measured = record["measurement"]
        if measured.get("status") not in ("ok","censored","saturated"):
            raise ValueError("unknown E3 measurement terminal status")
        statuses[measured["status"]] += 1
        commits.add(record["git_commit"])
        gates.add(record["gate_transaction_hash"])
        provers.add(record["prover"])
        if measured["status"] in measured_statuses:
            status = measured["status"]
            if not historical and (type(record.get('startUnixNs')) is not int
                    or type(record.get('endUnixNs')) is not int
                    or record['startUnixNs'] <= 0 or record['endUnixNs'] <= record['startUnixNs']):
                raise ValueError('E3 measured cell requires valid execution-order timestamps')
            if not historical and (measured.get("protocolVersion") != 2 or not re.fullmatch(r"(?:0x)?[0-9a-f]{64}", measured.get("workload_digest", ""))):
                raise ValueError("successful E3 needs policy-v2 actual workload digest")
            if not historical:
                if (not re.fullmatch(r"[0-9a-f]{40}",record.get("git_commit",""))
                        or measured.get("sourceRevision")!=record["git_commit"]
                        or measured.get("registryManifestSHA256")!=record.get("registry_manifest_sha256")):
                    raise ValueError("E3 actual binary source/manifest provenance differs from run metadata")
                trusted = record.get("trustedWorkload", {})
                axes = {"seed":seed,"np":125,"shipment":64,"epoch_s":60,"epochs":60}
                if catalog is not None:
                    if catalog.get('sourceRevision') != record.get('git_commit'):
                        raise ValueError('E3 catalog source revision differs from measured revision')
                    matching = [item for item in catalog['workloads']
                                if all(item.get(key) == value for key, value in axes.items())]
                    if (catalog_digest != record.get('registry_manifest_sha256') or len(matching) != 1
                            or matching[0] != trusted or catalog.get('acceptedPolicies') != record.get('acceptedPolicies')):
                        raise ValueError('E3 trusted workload does not match the independently supplied catalog')
                if (any(trusted.get(key)!=value for key,value in axes.items())
                        or trusted.get("offeredEvents") != measured.get("offered_events")
                        or trusted.get("offeredShipments") != measured.get("offered_shipments")
                        or str(trusted.get("digest", "")).removeprefix("0x").lower() != str(measured.get("workload_digest", "")).removeprefix("0x").lower()):
                    raise ValueError("E3 measured counts/digest differ from the prebuilt trusted workload")
                validate_offer_trace(measured.get('offerTimingMs'), trusted.get('scheduleSha256'),
                                     trusted['offeredEvents'], 3_600_000, trusted.get('pacingMaxLagMs'))
                metrics(measured,mode)
            if not historical and mode in ("proposed", "vecro-adapted") and measured.get("verificationKind") != "sp1-groth16":
                raise ValueError("E3 proof baseline must use real SP1 Groth16")
            if status == "ok" and (measured.get("epochs_completed") != 60 or not measured.get("queue_drained")
                    or measured.get("committed_events") != measured.get("offered_events")
                    or measured.get("committed_shipments", 0) <= 0
                    or measured.get("committed_shipments") != measured.get("offered_shipments")):
                raise ValueError(f"E3 {mode} seed {seed} claims success without 60 drained epochs")
            if status == "saturated" and (measured.get("queue_drained") is not False
                    or type(measured.get("committed_shipments")) is not int or measured["committed_shipments"] <= 0
                    or type(measured.get("committed_events")) is not int
                    or not measured["committed_shipments"] < measured.get("offered_shipments", 0)
                    or not measured["committed_events"] < measured.get("offered_events", 0)
                    or type(measured.get("epochs_completed")) is not int
                    or not 0 < measured["epochs_completed"] <= 60):
                raise ValueError(f"E3 {mode} seed {seed} saturated cell is not a measured undrained backlog")
            shipments = measured["committed_shipments"]
            if (not 8 <= measured["committed_events"] / shipments <= 64
                    or len(measured.get("audit_samples", [])) != shipments):
                raise ValueError(f"E3 {mode} seed {seed} has inconsistent shipment/audit counts")
            transactions = measured.get("transactions", [])
            if mode == "fabric-only" and transactions:
                raise ValueError("Fabric-only E3 has unexpected L1 transactions")
            if mode == "proposed" and len(transactions) != measured["epochs_completed"]:
                raise ValueError("proposed E3 needs one Anvil receipt per epoch")
            if mode == "hash-on-chain" and len(transactions) != measured["committed_shipments"]:
                raise ValueError("hash E3 needs one Anvil receipt per shipment")
            if mode == "vecro-adapted" and len(transactions) < measured["committed_shipments"]:
                raise ValueError("adapted token E3 needs at least one mint per shipment")
            for tx in transactions:
                if historical:
                    if not tx.get("transactionHash") or not tx.get("gasUsed"):
                        raise ValueError("E3 Anvil receipt is missing transaction hash or gas")
                else:
                    validate_receipt(tx, proof=mode in ("proposed", "vecro-adapted"))
                    if mode in ("proposed", "vecro-adapted"):
                        pair = {key: tx.get(key, "").lower() for key in ("certificateRoot", "polygonCommitment")}
                        if pair not in record["acceptedPolicies"]:
                            raise ValueError("E3 receipt policy pair outside trusted manifest")
            if not historical and mode in ("proposed", "vecro-adapted"):
                validate_receipt_chain(transactions)
    if len(commits) != 1:
        raise ValueError("E3 records have different Git commits")
    if len(gates) != 1 or len(provers) != 1:
        raise ValueError("E3 records used different gate receipts or provers")
    if not allow_partial and not historical and provers != {"cuda"}:
        raise ValueError("formal E3 requires the CUDA prover")
    if not historical and len(hardware) != 1:
        raise ValueError("paired E3 modes must use the same hardware")
    if not historical and len(registry_manifests) != 1:
        raise ValueError("E3 records used different trusted policy manifests")
    for seed in range(n_seeds):
        paired = [by_mode[mode][seed] for mode in MODES if seed in by_mode[mode]]
        ordered = sorted((record for record in paired if record['measurement']['status'] in measured_statuses and record.get('protocolVersion') == 2),
                         key=lambda record: record['mode_order_index'])
        if any(left['endUnixNs'] > right['startUnixNs'] for left, right in zip(ordered, ordered[1:])):
            raise ValueError(f'E3 seed {seed} execution order overlaps or differs from the planned order')
        digests = {record["measurement"].get("workload_digest") for record in paired if record["measurement"].get("workload_digest")}
        if not historical and len(digests) > 1:
            raise ValueError(f"E3 seed {seed} actual workload digests differ across modes")
        offered = {by_mode[mode][seed]["measurement"]["offered_events"]
                   for mode in MODES if seed in by_mode[mode]
                   and by_mode[mode][seed]["measurement"].get("offered_events") is not None}
        if len(offered) > 1:
            raise ValueError(f"E3 seed {seed} did not use the same offered workload across modes")
    full = all(set(by_mode[mode]) == set(range(n_seeds)) for mode in MODES)
    if not allow_partial and not historical and catalog is None:
        raise ValueError('formal E3 requires the independent trusted catalog')
    measured_all = sum(statuses.get(status, 0) for status in measured_statuses) == len(MODES) * n_seeds
    successful = (not allow_partial and full and measured_all and len(records) == len(MODES) * n_seeds
                  and not historical and catalog is not None and provers == {"cuda"})
    if not allow_partial and not successful:
        raise ValueError(f"formal E3 ({protocol}) needs all 4 modes x {n_seeds} measured paired seeds"
                         f" ({'/'.join(measured_statuses)}); statuses={dict(statuses)}")
    summary = {"formal": successful, "protocol": protocol, "seeds": n_seeds,
               "protocolAmendment": None if not amended else {
                   "seeds": list(range(n_seeds)), "originalSeeds": FULL_SEEDS,
                   "saturatedCellsIncluded": True,
                   "note": "saturated cells report shipments anchored inside the paced window; "
                           "audit latency there is queue-dominated, not service time"},
               "runs": len(records), "statuses": dict(statuses),
               "git_commit": next(iter(commits)), "protocolVersion": 2 if not historical else "historical",
               "completion_rate": statuses.get("ok", 0) / len(records), "saturation_rate": statuses.get("saturated", 0) / len(records),
               "units": {"throughput_lots_min": "shipments/min", "onchain_bytes_per_shipment": "bytes/shipment",
                         "gas_per_shipment": "gas/shipment", "completion_fraction": "anchored/offered shipments",
                         "prover_service_s_per_shipment": "proving s/shipment"}, "modes": {}, "paired_tests": []}
    for mode in MODES:
        included = [seed for seed in sorted(by_mode[mode]) if by_mode[mode][seed]["measurement"]["status"] in measured_statuses]
        valid = [metrics(by_mode[mode][seed]["measurement"], mode) for seed in included]
        summary["modes"][mode] = {"n_ok": sum(by_mode[mode][seed]["measurement"]["status"] == "ok" for seed in included),
                                  "n_saturated": sum(by_mode[mode][seed]["measurement"]["status"] == "saturated" for seed in included),
                                  "metrics": {}}
        for name in ("throughput_lots_min", "throughput_events_s", "completion_fraction", "audit_p25_ms", "audit_p50_ms",
                     "audit_p75_ms", "audit_p95_ms", "audit_p99_ms", "onchain_bytes_per_shipment", "gas_per_shipment",
                     "prover_service_s_per_shipment"):
            values = [row[name] for row in valid if row[name] is not None]
            summary["modes"][mode]["metrics"][name] = None if not values else {
                "mean": statistics.fmean(values), "median": percentile(values, 0.5),
                "iqr": [percentile(values, 0.25), percentile(values, 0.75)],
                "p95": percentile(values, 0.95), "bootstrap_mean_ci95": bootstrap_mean_ci(values),
            }
    if successful:
        rows = {mode: [metrics(by_mode[mode][seed]["measurement"], mode) for seed in range(n_seeds)] for mode in MODES}
        names = PAIRED_METRICS if amended else ("throughput_lots_min",)
        planned = []
        for name in names:
            for left_mode, right_mode in itertools.combinations(MODES, 2):
                left = [row[name] for row in rows[left_mode]]
                right = [row[name] for row in rows[right_mode]]
                if None not in left and None not in right:
                    planned.append((name, left_mode, right_mode, left, right))
        family = len(planned)
        for name, left_mode, right_mode, left, right in planned:
            p = wilcoxon_exact(left, right)
            summary["paired_tests"].append({"metric": name, "left": left_mode, "n": len(left),
                "right": right_mode, "wilcoxon_exact_p": p, "bonferroni_p": min(1.0, p * family),
                "bonferroni_family": family,
                "significant_0_05": p * family < 0.05, "cliffs_delta": cliffs_delta(left, right)})
    return summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--policy-manifest", type=Path, help="independent trusted E3 workload catalog; required for formal analysis")
    parser.add_argument("--allow-partial", action="store_true", help="pilot only; no formal p-values")
    parser.add_argument("--protocol", choices=sorted(PROTOCOLS), default="full",
                        help="full = predefined 30 seeds all drained; amended-10seed = declared seeds 0..9 with measured saturation")
    args = parser.parse_args()
    if args.out.exists() or args.out.resolve().parent == args.raw_dir.resolve():
        parser.error('output must be new and outside the raw record directory')
    records = [json.loads(path.read_text()) for path in sorted(args.raw_dir.glob("*.json"))]
    if not records:
        parser.error("no E3 raw records found")
    summary = analyze(records, args.allow_partial, protocol=args.protocol,
                      policy_manifest_bytes=args.policy_manifest.read_bytes() if args.policy_manifest else None)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open('x') as output:
        output.write(json.dumps(summary, indent=2) + "\n")
    print(f"E3 formal={summary['formal']} protocol={summary['protocol']} runs={summary['runs']} -> {args.out}")


if __name__ == "__main__":
    main()
