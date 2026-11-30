#!/usr/bin/env python3
"""Tests for the E4 harness (plan / run / analyze). Stdlib unittest, no third-party deps.

Run: python3 scripts/test_e4.py   (or `make e4-test`)
"""

import copy
import hashlib
import importlib.util
import json
import random
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent


def _load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


e4_plan = _load("e4_plan")
e4_run = _load("e4_run")
e4_analyze = _load("e4_analyze")
e4_merge = _load("e4_merge")
e4_preflight = _load("e4_preflight")
from policy_test_fixtures import receipt, native_evidence


PAIR = {"certificateRoot": "0x" + "11" * 32, "polygonCommitment": "0x" + "22" * 32}


def preflight_fixture():
    metadata = {"protocolVersion": 2, "verificationKind": "sp1-groth16", "registry_manifest_sha256": "a" * 64,
                "acceptedPolicies": [PAIR], "hardware": {"hostname": "fixture", "cpu_model": "fixture", "cpu_logical": 2, "ram_bytes": 1000, "gpu_model_driver": "fixture", "cuda_toolkit": "fixture", "os": "fixture"}, "samples": []}
    keys = {**PAIR, "workloadDigest": "0x" + "33" * 32, "leafVKeyDigest": "0x" + "44" * 32, "aggregateVKeyDigest": "0x" + "55" * 32, "oldNullifierRoot": "0x" + f"{1:064x}", "newNullifierRoot": "0x" + f"{2:064x}"}
    for events in (8, 64):
        for prover in ("cpu", "cuda"):
            for repetition in range(5):
                metadata["samples"].append({"events": events, "prover": prover, "repetition": repetition, "leaf_ms": 10, "aggregate_ms": 20, **keys,
                    "receipt": receipt("EpochAggregated",event_count=events*2,namespace=events+repetition+(100 if prover=="cuda" else 0))})
    return metadata


class TestPreflight(unittest.TestCase):
    def test_preflight_keeps_public_measurements_without_copying_private_fixture(self):
        record = preflight_fixture()
        metrics = {"leafCompressedProofMs": [8.25, 11.75], "aggregateGroth16ProofMs": 20.5,
                   "setupMs": 3.25, "registryAndWorkloadMs": 1.5, "witnessMs": [0.5, 0.75],
                   "leafSerializedProofBytes": [1000, 1100], "aggregateProofBytes": 356,
                   "aggregateCompressedProofMs": None, "groth16WrappingMs": None,
                   "peakRssBytes": None, "phaseBoundary": "prove plus verify; wrapping unavailable",
                   "leafProofPhases": [{"preparationMs": 1.0, "sdkProveMs": 6.0, "verifyAndPublicValuesMs": 1.25}],
                   "aggregateProofPhases": {"preparationMs": 2.0, "sdkProveMs": 17.0, "verifyAndPublicValuesMs": 1.5}}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "e3_epoch_gate"
            binary.touch()
            manifest = root / "policy.json"
            manifest.write_text(json.dumps({"protocolVersion": 2, "acceptedPolicies": [PAIR]}))
            def run(command, **kwargs):
                if command[0] == str(binary.resolve()):
                    events = int(command[command.index("--events-per-leaf") + 1])
                    sample = next(row for row in record["samples"] if row["events"] == events)
                    fixture = {**sample, **metrics, "protocolVersion": 2,
                               "verificationKind": "sp1-groth16", "sourceRevision": "a" * 40,
                               "proof": "private-test-proof", "witness": "private-test-witness"}
                    Path(command[command.index("--out") + 1]).write_text(json.dumps(fixture))
                    return e4_preflight.subprocess.CompletedProcess(command, 0)
                fixture = json.loads(Path(kwargs["env"]["E3_FIXTURE"]).read_text())
                return e4_preflight.subprocess.CompletedProcess(command, 0, json.dumps(fixture["receipt"]))
            argv = ["e4_preflight", "--binary", str(binary), "--raw-dir", str(root / "private"),
                    "--out", str(root / "preflight.json"), "--epoch-base", "10",
                    "--git-commit", "a" * 40, "--policy-manifest", str(manifest)]
            with patch.object(sys, "argv", argv), \
                 patch.object(e4_preflight, "verify_topology", return_value={}), \
                 patch.object(e4_preflight, "hardware_metadata", return_value=record["hardware"]), \
                 patch.object(e4_preflight.subprocess, "run", side_effect=run):
                e4_preflight.main()
            output = json.loads((root / "preflight.json").read_text())
            self.assertEqual(len(output["samples"]), 20)
            for sample in output["samples"]:
                self.assertEqual(sample.get("measurement"), metrics)
                self.assertEqual(sample["leaf_ms"], 10.0)
                self.assertEqual(sample["aggregate_ms"], 20.5)
            self.assertNotIn("private-test-proof", json.dumps(output))
            self.assertNotIn("private-test-witness", json.dumps(output))

    def test_cpu_gpu_requires_five_matching_repetitions_and_receipts(self):
        record = preflight_fixture()
        e4_preflight.validate_preflight(record)
        record["samples"][0]["workloadDigest"] = "0x" + "88" * 32
        with self.assertRaisesRegex(ValueError, "mismatch"):
            e4_preflight.validate_preflight(record)
        record = preflight_fixture()
        record["samples"].pop()
        with self.assertRaisesRegex(ValueError, "five CPU/GPU"):
            e4_preflight.validate_preflight(record)
        record = preflight_fixture()
        record["samples"][0]["receipt"]["status"] = 0
        with self.assertRaisesRegex(ValueError, "successful Anvil"):
            e4_preflight.validate_preflight(record)

    def test_fixture_receipt_policy_disagreement_is_rejected(self):
        record = preflight_fixture()
        record["samples"][0]["receipt"]["certificateRoot"] = "0x" + "ff" * 32
        with self.assertRaisesRegex(ValueError, "disagrees"):
            e4_preflight.validate_preflight(record)

    def test_receipt_rejects_fake_hash_address_event_args_and_root_chain(self):
        for field, value in (("transactionHash", "0xfake"),("registry","fixture"),("policyValid",False)):
            value_receipt=receipt();value_receipt[field]=value
            with self.assertRaises(ValueError):e4_preflight.validate_receipt(value_receipt)
        value_receipt=receipt();value_receipt["anchorEvent"]["args"]["newNullifierRoot"]="0x"+"ff"*32
        with self.assertRaises(ValueError):e4_preflight.validate_receipt(value_receipt)
        chain=[receipt(index=0),receipt(index=2)]
        with self.assertRaisesRegex(ValueError,"contiguous"):e4_preflight.validate_receipt_chain(chain)


class TestPlan(unittest.TestCase):
    def test_counts_match_issue(self):
        rows = list(e4_plan.generate_rows(e4_plan.PHASES))
        screening = [r for r in rows if r["phase"] == "screening"]
        confirmation = [r for r in rows if r["phase"] == "confirmation"]
        # 5x4x4 x1 seed, 3x3x3 x10 seed
        self.assertEqual(len(screening), 80)
        self.assertEqual(len(confirmation), 270)

    def test_seed_determinism(self):
        a = list(e4_plan.generate_rows(e4_plan.PHASES))
        b = list(e4_plan.generate_rows(e4_plan.PHASES))
        self.assertEqual([r["run_id"] for r in a], [r["run_id"] for r in b])

    def test_offered_load(self):
        row = next(r for r in e4_plan.generate_rows({"screening": e4_plan.PHASES["screening"]})
                   if r["np"] == 2000)
        self.assertAlmostEqual(row["offered_load_epm"], 3.84 * 2000, places=3)

    def test_epochs_target(self):
        self.assertTrue(all(r["epochs_target"] == 4
                            for r in e4_plan.generate_rows(e4_plan.PHASES)))


class TestStat(unittest.TestCase):
    def test_large_poisson_rate_does_not_underflow(self):
        sample = e4_run.poisson_event_count(random.Random(17), 38400)
        self.assertTrue(37000 < sample < 39800)

    def test_empty(self):
        s = e4_run.stat([])
        self.assertEqual(s["count"], 0)

    def test_percentiles(self):
        s = e4_run.stat(list(range(1, 101)))  # 1..100
        self.assertEqual(s["min"], 1)
        self.assertEqual(s["max"], 100)
        self.assertAlmostEqual(s["p50"], 50.5, places=1)
        self.assertTrue(94 <= s["p95"] <= 96)


class TestMockExecutor(unittest.TestCase):
    def test_deterministic(self):
        row = {"np": "500", "shipment": "64", "epoch_s": "120", "seed": "12345"}
        r1 = e4_run.MockExecutor().run(dict(row))
        r2 = e4_run.MockExecutor().run(dict(row))
        self.assertEqual(r1["offered_events"], r2["offered_events"])
        self.assertEqual(r1["throughput_eps"], r2["throughput_eps"])

    def test_real_executor_preserves_receipts_and_timings(self):
        class Completed:
            stdout = '{"status":"ok","epochs_completed":4,"queue_drained":true,"elapsed_s":120,"offered_events":16,"committed_events":16,"leaf_samples":[10,20],"aggregate_samples":[40],"audit_samples":[50],"gas_samples":[100],"calldata_samples":[200],"transactions":[1,2,3,4]}\n'

        executor = e4_run.RealE3Executor(300, binary="/tmp/e4_real_cell", fabric_gateway="http://127.0.0.1:8080",
                                          anchor_server="http://127.0.0.1:8546", prover="cpu")
        with patch.object(e4_run.subprocess, "run", return_value=Completed()):
            result = executor.run({"np": "125", "shipment": "16", "epoch_s": "30", "seed": "1"})
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["leaf_proving_ms"]["count"], 2)
        self.assertEqual(len(result["transactions"]), 4)

    def test_real_executor_failure_has_unknown_not_zero_metrics(self):
        executor = e4_run.RealE3Executor(300, binary="/tmp/e4_real_cell", fabric_gateway="http://127.0.0.1:8080",
                                          anchor_server="http://127.0.0.1:8546", prover="cpu")
        with patch.object(e4_run.subprocess, "run", side_effect=e4_run.subprocess.TimeoutExpired("cell", 300)):
            result = executor.run({"np": "125", "shipment": "16", "epoch_s": "30", "seed": "1"})
        self.assertEqual(result["status"], "censored")
        self.assertIn("timed out", result["censor_reason"])
        self.assertIsNone(result["throughput_eps"])
        self.assertIsNone(result["completion_rate"])

    def test_real_executor_keeps_measured_saturation(self):
        class Completed:
            stdout = '{"status":"saturated","censor_reason":"wall_time","epochs_completed":2,"queue_drained":false,"elapsed_s":300,"offered_events":100,"committed_events":50}\n'
        executor = e4_run.RealE3Executor(300, binary="/tmp/e4_real_cell", fabric_gateway="http://127.0.0.1:8080",
                                          anchor_server="http://127.0.0.1:8546", prover="cuda")
        with patch.object(e4_run.subprocess, "run", return_value=Completed()):
            result = executor.run({"np": "125", "shipment": "16", "epoch_s": "30", "seed": "1"})
        self.assertEqual(result["status"], "saturated")
        self.assertEqual(result["completion_rate"], 0.5)


def _cell_record(cell_id, np_, sh, ep, seed, status="ok", epc=4, executor="real-e3", split_host=False):
    z = {"count": 1, "mean": 1.0, "p50": 1.0, "p95": 1.0, "p99": 1.0, "min": 1.0, "max": 1.0, "sum": 1.0}
    return {
        "kind": "cell", "run_id": f"{cell_id}#s{seed}", "phase": "confirmation", "cell_id": cell_id,
        "np": np_, "shipment": sh, "epoch_s": ep, "seed": seed, "executor": executor, "status": status,
        "epochs_completed": epc, "queue_drained": status == "ok", "throughput_eps": 10.0,
        "offered_shipments": 1, "committed_shipments": 1 if status == "ok" else 0,
        "completion_rate": 1.0 if status == "ok" else 0.5, "leaf_proving_ms": z,
        "aggregate_proving_ms": z, "audit_latency_ms": z, "gas_used": z, "calldata_bytes": z,
        "split_host": split_host,
    }


class TestAnalyzeValidation(unittest.TestCase):
    def test_partial_analysis_never_emits_formal_figure_name_or_overwrites_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw, manifest, output = root / 'raw.jsonl', root / 'manifest.json', root / 'report'
            record = _cell_record('c', 125, 16, 30, 0, executor='mock')
            raw.write_text(json.dumps(record) + '\n')
            manifest.write_text(json.dumps({'phase': 'screening', 'runs_total': 1, 'seeds_per_cell': 1, 'executor': 'mock'}))
            command = [sys.executable, str(SCRIPTS / 'e4_analyze.py'), '--raw', str(raw), '--manifest', str(manifest),
                       '--out-dir', str(output), '--allow-partial', '--no-figures']
            subprocess.run(command, text=True, capture_output=True)
            self.assertTrue((output / 'figure2-nonformal.tex').is_file())
            self.assertFalse((output / 'figure2.tex').exists())
            report = output / 'report.md'
            before = report.read_bytes()
            retry = subprocess.run(command, text=True, capture_output=True)
            self.assertNotEqual(retry.returncode, 0)
            self.assertEqual(report.read_bytes(), before)

    def _validate(self, records, manifest, require_real=False, require_single_host=False):
        cells = e4_analyze.aggregate_cells(records)
        return e4_analyze.validate(records, manifest, cells, require_real, require_single_host)

    def test_formal_rejects_historical_protocol_records(self):
        record = _cell_record("c", 125, 16, 30, 1)
        record.update(offered_events=16, committed_events=16, transactions=[{"transactionHash": "0x1"}] * 4)
        errors, _ = self._validate([record], {"runs_total": 1, "e3_gate_passed": True, "preflight_ab": {"leaf8_cpu_ms": 1}, "seeds_per_cell": 1}, require_real=True)
        self.assertTrue(any("policy-v2" in error for error in errors))

    def test_require_real_rejects_mock(self):
        recs = [_cell_record("c", 1, 8, 30, 0, executor="mock")]
        errors, _ = self._validate(recs, {"seeds_per_cell": 1}, require_real=True)
        self.assertTrue(any("mock" in e for e in errors))

    def test_wrong_seed_count(self):
        recs = [_cell_record("c", 1, 8, 30, s) for s in range(3)]  # 3 seeds
        errors, _ = self._validate(recs, {"seeds_per_cell": 10})  # expected 10
        self.assertTrue(any("expected 10" in e for e in errors))

    def test_split_host_rejected(self):
        recs = [_cell_record("c", 1, 8, 30, 0, split_host=True)]
        errors, _ = self._validate(recs, {"seeds_per_cell": 1}, require_single_host=True)
        self.assertTrue(any("split-host" in e for e in errors))

    def test_epochs_not_four_rejected(self):
        recs = [_cell_record("c", 1, 8, 30, 0, status="ok", epc=3)]
        errors, _ = self._validate(recs, {"seeds_per_cell": 1})
        self.assertTrue(any("epochs_completed" in e for e in errors))

    def test_gas_and_calldata_are_per_shipment_and_medians_keep_saturation(self):
        first = _cell_record("c", 125, 16, 30, 1)
        second = _cell_record("c", 125, 16, 30, 2, status="saturated", epc=2)
        for record, shipments, gas in [(first, 4, 400), (second, 2, 100)]:
            record.update(committed_shipments=shipments, elapsed_s=60)
            record["gas_used"] = {"mean": gas / 4, "sum": gas}
            record["calldata_bytes"] = {"mean": 100, "sum": 400}
        cell = e4_analyze.aggregate_cells([first, second])[0]
        self.assertEqual(cell["gas_per_shipment_median"], 75)
        self.assertEqual(cell["calldata_bytes_per_shipment_median"], 150)
        self.assertEqual(cell["throughput_shipments_min_median"], 3)
        self.assertEqual(cell["saturation_rate"], .5)

    def test_saturated_cells_kept(self):
        recs = [_cell_record("c", 1, 8, 30, 0, status="saturated", epc=2)]
        cells = e4_analyze.aggregate_cells(recs)
        self.assertEqual(cells[0]["n_saturated"], 1)
        # saturated must not be dropped from the aggregate
        self.assertEqual(cells[0]["runs"], 1)

    def test_audit_percentiles_separate_complete_and_partial_runs(self):
        complete = _cell_record('c', 125, 64, 30, 0)
        partial = _cell_record('c', 125, 64, 30, 1, status='censored', epc=2)
        complete['audit_latency_ms'] = {**complete['audit_latency_ms'], 'p50': 10, 'p95': 15, 'p99': 20}
        partial['audit_latency_ms'] = {**partial['audit_latency_ms'], 'p50': 100, 'p95': 150, 'p99': 200}
        cell = e4_analyze.aggregate_cells([complete, partial])[0]
        self.assertEqual(cell['audit_p99_ms'], 110)
        self.assertEqual(cell['audit_p99_ok_ms'], 20)
        self.assertEqual(cell['audit_p50_ok_ms'], 10)
        self.assertEqual(cell['n_censored'], 1)


class TestFormalCoverage(unittest.TestCase):
    def test_complete_predefined_screening_v2_records_pass_and_tampered_axes_fail(self):
        plan = list(e4_plan.generate_rows({"screening": e4_plan.PHASES["screening"]}))
        records = []
        trace = [[0, i, i * 10, i * 10] for i in range(16)]
        digest = hashlib.sha256(json.dumps([row[:3] for row in trace], separators=(',', ':')).encode()).hexdigest()
        for row in plan:
            record = _cell_record(row["cell_id"], row["np"], row["shipment"], row["epoch_s"], row["seed"])
            record.update(phase="screening", offered_events=16, committed_events=16, elapsed_s=60,
                          protocolVersion=2, verificationKind="sp1-groth16", workload_digest="a" * 64, registry_manifest_sha256="a" * 64,
                          registryManifestSHA256="a"*64,sourceRevision="b"*40, offerTimingMs=trace)
            record["trustedWorkload"]={"seed":row["seed"],"np":row["np"],"shipment":row["shipment"],"epoch_s":row["epoch_s"],"epochs":4,
                "offeredEvents":16,"offeredShipments":1,"digest":"0x"+"a"*64,
                "scheduleSha256":digest,"pacingMaxLagMs":125}
            record["transactions"] = [receipt(index=i,namespace=row["seed"]) for i in range(4)]
            record["gas_used"] = {"count": 4, "mean": 1000, "sum": 4000}
            record["calldata_bytes"] = {"count": 4, "mean": 320, "sum": 1280}
            records.append(record)
        preflight = preflight_fixture()
        manifest = {"phase": "screening", "runs_total": 80, "seeds_per_cell": 1, "e3_gate_passed": True,
                    "protocolVersion": 2, "verificationKind": "sp1-groth16", "registry_manifest_sha256": "a" * 64,
                    "acceptedPolicies": [PAIR], "preflight_ab": preflight, "hardware": preflight["hardware"],
                    "software":{"git_commit":"b"*40},"topology":{"prover":"cuda"},"trustedWorkloads":[record["trustedWorkload"] for record in records]}
        catalog_bytes = json.dumps({'protocolVersion': 2, 'sourceRevision': 'b' * 40, 'acceptedPolicies': manifest['acceptedPolicies'],
                                    'workloads': manifest['trustedWorkloads']}).encode()
        catalog_hash = hashlib.sha256(catalog_bytes).hexdigest()
        manifest['registry_manifest_sha256'] = preflight['registry_manifest_sha256'] = catalog_hash
        for record in records:
            record['registry_manifest_sha256'] = record['registryManifestSHA256'] = catalog_hash
        string_plan = [{key: str(value) for key, value in row.items()} for row in plan]
        errors, _ = e4_analyze.validate(records, manifest, e4_analyze.aggregate_cells(records), True, True, string_plan)
        self.assertTrue(any('independent' in error for error in errors))
        errors, _ = e4_analyze.validate(records, manifest, e4_analyze.aggregate_cells(records), True, True, string_plan,
                                       policy_manifest_bytes=catalog_bytes)
        self.assertEqual(errors, [])
        cpu_manifest = copy.deepcopy(manifest)
        cpu_manifest['topology'] = {'prover': 'cpu'}
        errors, _ = e4_analyze.validate(records, cpu_manifest, e4_analyze.aggregate_cells(records), True, True, string_plan,
                                       policy_manifest_bytes=catalog_bytes)
        self.assertTrue(any('cuda' in error.lower() for error in errors))
        from test_e2_real_analyze import complete_fixture
        readiness = complete_fixture(seeds=1, lots_per_seed=1)[0][0]['preflight']
        readiness['topology'] = native_evidence()
        runtime_records = copy.deepcopy(records)
        for item in runtime_records:
            item['runtimePreflight'] = copy.deepcopy(readiness)
            item['topologyEvidence'] = copy.deepcopy(readiness['topology'])
            item['gpuAllocation'] = {'cudaVisibleDevices': 'MIG-fixture', 'slurmJobId': '123'}
        runtime_manifest = copy.deepcopy(manifest)
        runtime_manifest['preflight_ab'] = None
        runtime_manifest['hardware'] = readiness['hardware']
        runtime_manifest['topology'] = {'prover': 'cuda'}
        runtime_manifest['software']['sp1_version'] = readiness['software']['sp1_version']
        runtime_manifest['software']['anvil_version'] = readiness['topology']['anvilClientVersion']
        errors, _ = e4_analyze.validate(runtime_records, runtime_manifest, e4_analyze.aggregate_cells(runtime_records), True, True, string_plan,
                                       policy_manifest_bytes=catalog_bytes)
        self.assertEqual(errors, [])
        runtime_records[0]['runtimePreflight']['hardware']['gpu_model_driver'] = None
        errors, _ = e4_analyze.validate(runtime_records, runtime_manifest, e4_analyze.aggregate_cells(runtime_records), True, True, string_plan,
                                       policy_manifest_bytes=catalog_bytes)
        self.assertTrue(any('preflight' in error.lower() for error in errors))
        runtime_records[0]['runtimePreflight'] = copy.deepcopy(readiness)
        runtime_records[0]['gpuAllocation']['slurmJobId'] = '999'
        errors, _ = e4_analyze.validate(runtime_records, runtime_manifest, e4_analyze.aggregate_cells(runtime_records), True, True, string_plan,
                                       policy_manifest_bytes=catalog_bytes)
        self.assertTrue(any('gpu allocation' in error.lower() for error in errors))
        runtime_records[0]['gpuAllocation']['slurmJobId'] = '123'
        runtime_manifest['topology']['prover'] = 'cpu'
        errors, _ = e4_analyze.validate(runtime_records, runtime_manifest, e4_analyze.aggregate_cells(runtime_records), True, True, string_plan,
                                       policy_manifest_bytes=catalog_bytes)
        self.assertTrue(any('cuda' in error.lower() for error in errors))
        runtime_manifest['topology']['prover'] = 'cuda'
        runtime_records[0]['runtimePreflight']['software']['sp1_version'] = 'wrong-version'
        errors, _ = e4_analyze.validate(runtime_records, runtime_manifest, e4_analyze.aggregate_cells(runtime_records), True, True, string_plan,
                                       policy_manifest_bytes=catalog_bytes)
        self.assertTrue(any('preflight' in error.lower() for error in errors))
        with tempfile.TemporaryDirectory() as directory:
            shard_paths = []
            for index, record in enumerate(records):
                shard = Path(directory) / str(index); shard.mkdir()
                sample = copy.deepcopy(record)
                sample['runtimePreflight'] = copy.deepcopy(readiness)
                sample['runtimePreflight']['topology']['jobId'] = str(1000 + index)
                sample['topologyEvidence'] = copy.deepcopy(sample['runtimePreflight']['topology'])
                sample['gpuAllocation'] = {'cudaVisibleDevices': 'MIG-fixture', 'slurmJobId': str(1000 + index)}
                raw = shard / 'raw.jsonl'; raw.write_text(json.dumps(sample) + '\n')
                (shard / 'manifest.json').write_text(json.dumps({**runtime_manifest, 'runs_total': 1, 'executor': 'real-e3'}))
                shard_paths.append(raw)
            merged, _ = e4_merge.merge(string_plan, shard_paths, 'screening', policy_manifest_bytes=catalog_bytes)
            self.assertEqual(len({r['runtimePreflight']['topology']['jobId'] for r in merged}), 80)
        censored_without_trace = copy.deepcopy(records)
        censored_without_trace[0].update(status='censored', censor_reason='stopped early', offerTimingMs=None)
        errors, warnings = e4_analyze.validate(censored_without_trace, manifest, e4_analyze.aggregate_cells(censored_without_trace), True, True, string_plan,
                                               policy_manifest_bytes=catalog_bytes)
        self.assertEqual(errors, [])
        self.assertTrue(any('pacing' in warning for warning in warnings))
        failed_run = copy.deepcopy(records)
        failed_run[0].update(status='censored', censor_reason='binary failed to start',
                             epochs_completed=0, transactions=[], sourceRevision=None,
                             registryManifestSHA256=None, elapsed_s=None,
                             offered_events=None, committed_events=None,
                             throughput_eps=None, completion_rate=None)
        errors, _ = e4_analyze.validate(failed_run, manifest, e4_analyze.aggregate_cells(failed_run), True, True, string_plan,
                                       policy_manifest_bytes=catalog_bytes)
        self.assertTrue(any('provenance differs' in error for error in errors))
        censored_run = copy.deepcopy(records)
        censored_run[0].update(status='censored', censor_reason='stopped early',
                               epochs_completed=0, transactions=[], workload_digest='c' * 64)
        errors, _ = e4_analyze.validate(censored_run, manifest, e4_analyze.aggregate_cells(censored_run), True, True, string_plan,
                                       policy_manifest_bytes=catalog_bytes)
        self.assertTrue(any('actual workload differs' in error for error in errors))
        censored_run = copy.deepcopy(records)
        censored_run[0].update(status='censored', censor_reason='stopped during drain')
        censored_run[0]['transactions'][0]['status'] = 0
        errors, _ = e4_analyze.validate(censored_run, manifest, e4_analyze.aggregate_cells(censored_run), True, True, string_plan,
                                       policy_manifest_bytes=catalog_bytes)
        self.assertTrue(any('successful Anvil' in error for error in errors))
        censored_run = copy.deepcopy(records)
        censored_run[0].update(status='censored', censor_reason='stopped during drain')
        censored_run[0]['gas_used']['sum'] = 1
        errors, _ = e4_analyze.validate(censored_run, manifest, e4_analyze.aggregate_cells(censored_run), True, True, string_plan,
                                       policy_manifest_bytes=catalog_bytes)
        self.assertTrue(any('gas_used' in error and 'receipt' in error for error in errors))
        records[0]['gas_used']['sum'] = 1
        errors, _ = e4_analyze.validate(records, manifest, e4_analyze.aggregate_cells(records), True, True, string_plan,
                                       policy_manifest_bytes=catalog_bytes)
        self.assertTrue(any('gas_used' in error and 'receipt' in error for error in errors))
        records[0]['gas_used']['sum'] = 4000
        records[0]['calldata_bytes']['sum'] = 1
        errors, _ = e4_analyze.validate(records, manifest, e4_analyze.aggregate_cells(records), True, True, string_plan,
                                       policy_manifest_bytes=catalog_bytes)
        self.assertTrue(any('calldata_bytes' in error and 'receipt' in error for error in errors))
        records[0]['calldata_bytes']['sum'] = 1280
        wrong_catalog = json.loads(catalog_bytes)
        wrong_catalog['sourceRevision'] = 'c' * 40
        wrong_bytes = json.dumps(wrong_catalog).encode()
        altered_manifest = copy.deepcopy(manifest)
        altered_manifest['registry_manifest_sha256'] = hashlib.sha256(wrong_bytes).hexdigest()
        errors, _ = e4_analyze.validate(records, altered_manifest, e4_analyze.aggregate_cells(records), True, True, string_plan,
                                       policy_manifest_bytes=wrong_bytes)
        self.assertTrue(any('catalog' in error and 'revision' in error for error in errors))
        with tempfile.TemporaryDirectory() as directory:
            shard_paths = []
            shard_manifest = {**manifest, 'runs_total': 1, 'executor': 'real-e3'}
            for index, record in enumerate(records):
                shard = Path(directory) / str(index)
                shard.mkdir()
                sample = copy.deepcopy(record)
                if index == 0:
                    sample.update(status='censored', censor_reason='synthetic pacing failure',
                                  epochs_completed=2, queue_drained=False, transactions=sample['transactions'][:2])
                    sample['gas_used'] = {'count': 2, 'mean': 1000, 'sum': 2000}
                    sample['calldata_bytes'] = {'count': 2, 'mean': 320, 'sum': 640}
                raw = shard / 'raw.jsonl'
                raw.write_text(json.dumps(sample) + '\n')
                (shard / 'manifest.json').write_text(json.dumps(shard_manifest))
                shard_paths.append(raw)
            merged, merged_manifest = e4_merge.merge(string_plan, shard_paths, 'screening',
                                                       policy_manifest_bytes=catalog_bytes)
            self.assertEqual(len(merged), 80)
            self.assertEqual(merged_manifest['runs_total'], 80)
            self.assertEqual(sum(row['status'] == 'censored' for row in merged), 1)
            with self.assertRaisesRegex(ValueError, 'catalog'):
                e4_merge.merge(string_plan, shard_paths, 'screening', policy_manifest_bytes=catalog_bytes + b' ')
        records[0]['audit_latency_ms'] = {**records[0]['audit_latency_ms'], 'count': 2}
        errors, _ = e4_analyze.validate(records, manifest, e4_analyze.aggregate_cells(records), True, True, string_plan,
                                       policy_manifest_bytes=catalog_bytes)
        self.assertTrue(any('shipment/audit' in error for error in errors))
        records[0]['audit_latency_ms'] = {**records[0]['audit_latency_ms'], 'count': 1}
        records[0]['trustedWorkload']['pacingMaxLagMs'] = 1000
        errors, _ = e4_analyze.validate(records, manifest, e4_analyze.aggregate_cells(records), True, True, string_plan,
                                       policy_manifest_bytes=catalog_bytes)
        self.assertTrue(any('independent trusted catalog' in error for error in errors))
        records[0]['trustedWorkload']['pacingMaxLagMs'] = 125
        saved = records[0].pop('offerTimingMs')
        errors, _ = e4_analyze.validate(records, manifest, e4_analyze.aggregate_cells(records), True, True, string_plan,
                                       policy_manifest_bytes=catalog_bytes)
        self.assertTrue(any('offer trace' in error for error in errors))
        records[0]['offerTimingMs'] = saved
        preflight['topologyEvidence'] = native_evidence()
        for record in records:
            record['topologyEvidence'] = native_evidence()
        errors, _ = e4_analyze.validate(records, manifest, e4_analyze.aggregate_cells(records), True, True, string_plan,
                                       policy_manifest_bytes=catalog_bytes)
        self.assertEqual(errors, [])
        records[0]['topologyEvidence']['fabricProcesses'].pop('peer2')
        errors, _ = e4_analyze.validate(records, manifest, e4_analyze.aggregate_cells(records), True, True, string_plan)
        self.assertTrue(any('native' in error for error in errors))
        records[0]['topologyEvidence'] = native_evidence()
        records[0]["sourceRevision"]="c"*40
        errors,_=e4_analyze.validate(records,manifest,e4_analyze.aggregate_cells(records),True,True,string_plan)
        self.assertTrue(any("provenance differs" in error for error in errors))
        records[0]["sourceRevision"]="b"*40
        records[0]["shipment"] = 999
        errors, _ = e4_analyze.validate(records, manifest, e4_analyze.aggregate_cells(records), True, True, string_plan)
        self.assertTrue(any("axes do not match" in error for error in errors))

    def test_formal_grid_cannot_be_skipped_by_omitting_plan(self):
        errors,_=e4_analyze.validate([], {"phase":"screening","runs_total":0}, [],True,True)
        self.assertTrue(any("predefined plan" in error for error in errors))


class TestMerge(unittest.TestCase):
    def test_merge_passes_independent_catalog_to_formal_validation(self):
        row = {'phase': 'screening', 'run_id': 'cell#s7', 'cell_id': 'cell',
               'np': '125', 'shipment': '16', 'epoch_s': '30', 'seed': '7'}
        record = _cell_record('cell', 125, 16, 30, 7)
        record['phase'] = 'screening'
        with tempfile.TemporaryDirectory() as directory:
            raw = Path(directory) / 'raw.jsonl'
            raw.write_text(json.dumps(record) + '\n')
            raw.with_name('manifest.json').write_text(json.dumps({'runs_total': 1, 'executor': 'real-e3'}))
            with patch.object(e4_merge, 'validate', return_value=([], [])) as validate:
                merged, _ = e4_merge.merge([row], [raw], 'screening', policy_manifest_bytes=b'catalog')
            self.assertEqual(merged[0]['run_id'], 'cell#s7')
            self.assertEqual(validate.call_args.kwargs['policy_manifest_bytes'], b'catalog')

    def test_requires_all_shards(self):
        row = {"phase": "screening", "run_id": "one", "cell_id": "cell",
               "np": "125", "shipment": "16", "epoch_s": "30", "seed": "7"}
        with self.assertRaisesRegex(ValueError, "incomplete"):
            e4_merge.merge([row], [], "screening")

    def test_historical_single_shard_cannot_claim_a_complete_formal_phase(self):
        row = {"phase": "screening", "run_id": "cell#s7", "cell_id": "cell",
               "np": "125", "shipment": "16", "epoch_s": "30", "seed": "7"}
        record = _cell_record("cell", 125, 16, 30, 7)
        record.update(phase="screening", offered_events=16, committed_events=16,
                      transactions=[{"transactionHash": "0x1"}] * 4)
        manifest = {"phase": "screening", "runs_total": 1, "executor": "real-e3",
                    "e3_gate_passed": True, "e3_manifest_ref": "gate.json",
                    "preflight_ab": {"leaf8_cpu_ms": 1}, "software": {"git_commit": "abc"},
                    "topology": {}, "seeds_per_cell": 1, "split_host": False}
        with tempfile.TemporaryDirectory() as directory:
            raw = Path(directory) / "raw.jsonl"
            raw.write_text(json.dumps(record) + "\n")
            raw.with_name("manifest.json").write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "policy-v2"):
                e4_merge.merge([row], [raw], "screening")


class TestConfirmationSeedAmendment(unittest.TestCase):
    def _phase(self, plan):
        trace = [[0, i, i * 10, i * 10] for i in range(16)]
        digest = hashlib.sha256(json.dumps([row[:3] for row in trace], separators=(',', ':')).encode()).hexdigest()
        records = []
        for row in plan:
            record = _cell_record(row["cell_id"], row["np"], row["shipment"], row["epoch_s"], row["seed"])
            record.update(phase="confirmation", offered_events=16, committed_events=16, elapsed_s=60,
                          protocolVersion=2, verificationKind="sp1-groth16", workload_digest="a" * 64,
                          sourceRevision="b" * 40, offerTimingMs=trace)
            record["trustedWorkload"] = {"seed": row["seed"], "np": row["np"], "shipment": row["shipment"],
                                         "epoch_s": row["epoch_s"], "epochs": 4, "offeredEvents": 16, "offeredShipments": 1,
                                         "digest": "0x" + "a" * 64, "scheduleSha256": digest, "pacingMaxLagMs": 125}
            record["transactions"] = [receipt(index=i, namespace=row["seed"]) for i in range(4)]
            record["gas_used"] = {"count": 4, "mean": 1000, "sum": 4000}
            record["calldata_bytes"] = {"count": 4, "mean": 320, "sum": 1280}
            records.append(record)
        preflight = preflight_fixture()
        manifest = {"phase": "confirmation", "runs_total": len(records), "seeds_per_cell": 3, "e3_gate_passed": True,
                    "protocolVersion": 2, "verificationKind": "sp1-groth16", "acceptedPolicies": [PAIR],
                    "preflight_ab": preflight, "hardware": preflight["hardware"], "software": {"git_commit": "b" * 40},
                    "topology": {"prover": "cuda"}, "trustedWorkloads": [r["trustedWorkload"] for r in records],
                    "protocolAmendment": {"confirmationSeedsPerCell": 3, "originalSeedsPerCell": 10, "reason": "fixture"}}
        catalog = json.dumps({'protocolVersion': 2, 'sourceRevision': 'b' * 40, 'acceptedPolicies': [PAIR],
                              'workloads': manifest['trustedWorkloads']}).encode()
        manifest['registry_manifest_sha256'] = preflight['registry_manifest_sha256'] = hashlib.sha256(catalog).hexdigest()
        for record in records:
            record['registry_manifest_sha256'] = record['registryManifestSHA256'] = manifest['registry_manifest_sha256']
        return records, manifest, catalog

    def _errors(self, records, manifest, catalog, plan):
        return e4_analyze.validate(records, manifest, e4_analyze.aggregate_cells(records), True, True, plan,
                                   policy_manifest_bytes=catalog)[0]

    def test_declared_three_seed_confirmation_passes_and_undeclared_truncation_fails(self):
        full = [{k: str(v) for k, v in row.items()}
                for row in e4_plan.generate_rows({"confirmation": e4_plan.PHASES["confirmation"]})]
        kept = e4_plan.protocol_rows(full, "confirmation", e4_plan.AMENDED_CONFIRMATION_SEEDS)
        self.assertEqual(len(kept), 27 * 3)
        self.assertEqual({row["seed_index"] for row in kept}, {"0", "1", "2"})
        records, manifest, catalog = self._phase([{**row, **{k: int(row[k]) for k in ("np", "shipment", "epoch_s", "seed")}}
                                                  for row in kept])
        self.assertEqual(self._errors(records, manifest, catalog, full), [])
        undeclared = copy.deepcopy(manifest)
        undeclared.pop("protocolAmendment")
        self.assertTrue(any("differ from committed plan" in e for e in self._errors(records, undeclared, catalog, full)))
        mismatched = copy.deepcopy(manifest)
        mismatched["seeds_per_cell"] = 10
        self.assertTrue(any("confirmationSeedsPerCell" in e for e in self._errors(records, mismatched, catalog, full)))
        missing = records[:-1]
        manifest_missing = dict(manifest, runs_total=len(missing))
        self.assertTrue(any("differ from committed plan" in e for e in self._errors(missing, manifest_missing, catalog, full)))
        with self.assertRaises(ValueError):
            e4_plan.protocol_rows(full, "screening", 3)
        with self.assertRaises(ValueError):
            e4_plan.protocol_rows(full, "confirmation", 11)


if __name__ == "__main__":
    unittest.main(verbosity=2)
