#!/usr/bin/env python3
"""Small deterministic checks for E3 comparison statistics and strict coverage."""
import unittest
import hashlib
import json
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import e3_run
from e3_analyze import analyze, bootstrap_mean_ci, metrics, wilcoxon_exact
from e3_run import MODES, mode_order
from policy_test_fixtures import receipt


class E3AnalysisTests(unittest.TestCase):
    def test_analysis_cannot_overwrite_raw_or_existing_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw_dir = root / 'raw'
            raw_dir.mkdir()
            raw = raw_dir / 'run.json'
            record = {'mode': 'fabric-only', 'seed': 0, 'np': 125, 'lambda_events_per_min': 480,
                      'duration_min': 60, 'shipment': 64, 'epochs_target': 60, 'git_commit': 'abc',
                      'gate_transaction_hash': '0x1', 'prover': 'cuda',
                      'measurement': {'status': 'censored', 'offered_events': 10}}
            original = json.dumps(record)
            raw.write_text(original)
            command = [sys.executable, str(Path(e3_run.__file__).with_name('e3_analyze.py')),
                       '--raw-dir', str(raw_dir), '--out', str(raw), '--allow-partial']
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(raw.read_text(), original)
            inside_raw = raw_dir / 'analysis.json'
            command[command.index('--out') + 1] = str(inside_raw)
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(inside_raw.exists())
            report = root / 'report.json'
            command[command.index('--out') + 1] = str(report)
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            first_report = report.read_bytes()
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(report.read_bytes(), first_report)

    def test_supervisor_timeout_is_censored_not_saturation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary, policy, gate, isolation, out = [root / name for name in ('binary', 'policy', 'gate', 'isolation', 'out')]
            binary.touch()
            pair = {'certificateRoot': '0x' + '11' * 32, 'polygonCommitment': '0x' + '22' * 32}
            policy.write_text(json.dumps({'protocolVersion': 2, 'acceptedPolicies': [pair], 'workloads': [
                {'seed': 0, 'np': 125, 'shipment': 64, 'epoch_s': 60, 'epochs': 60}]}))
            gate.write_text(json.dumps({'protocolVersion': 2, 'verificationKind': 'sp1-groth16', 'registry': 'x',
                'status': 'passed', 'anvilReceiptStatus': 1, 'transactionHash': 'x', 'gitCommit': 'a' * 40}))
            isolation.write_text(json.dumps({'protocolVersion': 2, 'sourceRevision': 'a' * 40, 'freshLedger': True,
                'seed': 0, 'mode': 'fabric-only', 'computeHost': socket.gethostname(),
                'order': mode_order(0).index('fabric-only'), 'namespace': 'test', 'runtimePath': directory}))
            argv = ['e3_run', '--binary', str(binary), '--policy-manifest', str(policy), '--gate', str(gate),
                    '--isolation-manifest', str(isolation), '--out', str(out), '--mode', 'fabric-only',
                    '--seed', '0', '--git-commit', 'a' * 40]
            with patch.object(sys, 'argv', argv), patch.object(e3_run, 'verify_topology', return_value={'anvilClientVersion': 'test'}), \
                 patch.object(e3_run, 'hardware_metadata', return_value={}), \
                 patch.object(e3_run.subprocess, 'run', side_effect=subprocess.TimeoutExpired('cell', 8100)):
                e3_run.main()
            result = json.loads(out.read_text())['measurement']
            self.assertEqual(result['status'], 'censored')
            self.assertIn('timed out', result['censor_reason'])

    def test_audit_tail_and_quartiles_use_per_shipment_samples(self):
        measured = {'elapsed_s': 3600, 'committed_shipments': 4, 'committed_events': 32,
                    'audit_samples': [10, 20, 30, 40], 'gas_samples': [],
                    'calldata_samples': [], 'transactions': []}
        result = metrics(measured, 'fabric-only')
        self.assertEqual(result['audit_p25_ms'], 17.5)
        self.assertEqual(result['audit_p75_ms'], 32.5)
        self.assertAlmostEqual(result['audit_p99_ms'], 39.7)

    def test_mode_order_rotates_every_mode_through_every_position(self):
        for position in range(4):
            self.assertEqual({mode_order(seed)[position] for seed in range(4)}, set(MODES))

    def test_historical_records_cannot_be_formal_v2(self):
        row = {"mode": "fabric-only", "seed": 0, "np": 125,
               "lambda_events_per_min": 480, "duration_min": 60, "shipment": 64,
               "epochs_target": 60, "git_commit": "abc", "gate_transaction_hash": "0x1",
               "prover": "cuda", "measurement": {"status": "censored", "offered_events": 10}}
        with self.assertRaisesRegex(ValueError, "policy-v2"):
            analyze([row])
        self.assertFalse(analyze([row], allow_partial=True)["formal"])

    def test_wilcoxon_exact_all_positive_six_pairs(self):
        self.assertAlmostEqual(wilcoxon_exact([2, 3, 4], [1, 1, 1]), 0.25)

    def test_wilcoxon_ties_and_zeros(self):
        self.assertEqual(wilcoxon_exact([1, 2], [1, 2]), 1)
        self.assertEqual(wilcoxon_exact([2, 1], [1, 2]), 1)

    def test_bootstrap_constant(self):
        self.assertEqual(bootstrap_mean_ci([7.0] * 30), [7.0, 7.0])

    def test_formal_rejects_partial(self):
        row = {"mode": "proposed", "seed": 0, "np": 125,
               "lambda_events_per_min": 480, "duration_min": 60, "shipment": 64,
               "epochs_target": 60, "git_commit": "abc", "gate_transaction_hash": "0x1",
               "prover": "cuda", "measurement": {"status": "censored", "offered_events": 10}}
        with self.assertRaisesRegex(ValueError, "policy-v2"):
            analyze([row])

    def test_complete_synthetic_matrix_exercises_six_paired_tests(self):
        records = []
        trace = [[i // 64, i % 64, i * 3_599_000 // 28_799, i * 3_599_000 // 28_799] for i in range(28_800)]
        schedule_sha = hashlib.sha256(json.dumps([row[:3] for row in trace], separators=(',', ':')).encode()).hexdigest()
        for seed in range(30):
            for index, mode in enumerate(MODES):
                count = 0 if mode == "fabric-only" else 60 if mode == "proposed" else 450
                measured = {"status": "ok", "epochs_completed": 60, "queue_drained": True,
                            "offered_events": 28800, "committed_events": 28800,
                            "offered_shipments": 450, "committed_shipments": 450,
                            "elapsed_s": 3600 + index * 10 + seed,
                            "offerTimingMs": trace,
                            "audit_samples": [100 + index] * 450, "gas_samples": [1000] * count,
                            "calldata_samples": [320] * count,
                            "protocolVersion": 2, "verificationKind": "sp1-groth16",
                            "sourceRevision":"b"*40,"registryManifestSHA256":"a"*64,
                            "workload_digest": f"{seed:064x}",
                            "transactions": [receipt("EpochAggregated" if mode == "proposed" else "TokenMinted" if mode == "vecro-adapted" else "hash", i, 480 if mode == "proposed" else 64, 8 if mode == "proposed" else 1, seed*4+index) for i in range(count)]}
                records.append({"protocolVersion": 2, "registry_manifest_sha256": "a" * 64,
                                "acceptedPolicies": [{"certificateRoot": "0x" + "11" * 32, "polygonCommitment": "0x" + "22" * 32}],
                                "hardware": {"hostname": "fixture", "cpu_model": "fixture", "cpu_logical": 2, "ram_bytes": 1000, "gpu_model_driver": "fixture", "cuda_toolkit": "fixture", "os": "fixture"},
                                "ledgerIsolation":{"protocolVersion":2,"freshLedger":True,"sourceRevision":"b"*40,
                                    "seed":seed,"mode":mode,"computeHost":"fixture","order":mode_order(seed).index(mode),
                                    "namespace":f"seed-{seed}-{mode}","runtimePath":f"/tmp/seed-{seed}-{mode}"},
                                "software": {"sp1_version": "fixture", "fabric_images": {"peer": "fixture"}, "anvil_version": "fixture"},
                                "mode_order": mode_order(seed), "mode_order_index": mode_order(seed).index(mode), "mode": mode, "seed": seed, "np": 125,
                                "startUnixNs": 1_000_000 + seed * 1_000 + mode_order(seed).index(mode) * 100,
                                "endUnixNs": 1_000_050 + seed * 1_000 + mode_order(seed).index(mode) * 100,
                                "lambda_events_per_min": 480, "duration_min": 60,
                                "shipment": 64, "epochs_target": 60, "git_commit": "b"*40,
                                "gate_transaction_hash": "0x1", "prover": "cuda",
                                "trustedWorkload": {"seed":seed,"np":125,"shipment":64,"epoch_s":60,"epochs":60,
                                    "offeredEvents":28800,"offeredShipments":450,"digest":f"0x{seed:064x}",
                                    "scheduleSha256":schedule_sha,"pacingMaxLagMs":125},
                                "measurement": measured})
        manifest_bytes = json.dumps({'protocolVersion': 2, 'sourceRevision': 'b' * 40, 'acceptedPolicies': records[0]['acceptedPolicies'],
                                     'workloads': [records[seed * 4]['trustedWorkload'] for seed in range(30)]}).encode()
        manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
        for record in records:
            record['registry_manifest_sha256'] = manifest_hash
            record['measurement']['registryManifestSHA256'] = manifest_hash
        def checked():
            return analyze(records, policy_manifest_bytes=manifest_bytes)
        with self.assertRaisesRegex(ValueError, 'catalog'):
            analyze(records)
        wrong_catalog = json.loads(manifest_bytes)
        wrong_catalog['sourceRevision'] = 'c' * 40
        wrong_bytes = json.dumps(wrong_catalog).encode()
        wrong_hash = hashlib.sha256(wrong_bytes).hexdigest()
        for record in records:
            record['registry_manifest_sha256'] = record['measurement']['registryManifestSHA256'] = wrong_hash
        with self.assertRaisesRegex(ValueError, 'catalog.*revision'):
            analyze(records, policy_manifest_bytes=wrong_bytes)
        for record in records:
            record['registry_manifest_sha256'] = record['measurement']['registryManifestSHA256'] = manifest_hash
        result = checked()
        self.assertTrue(result["formal"])
        self.assertEqual(len(result["paired_tests"]), 6)
        diagnostic = analyze(records, allow_partial=True, policy_manifest_bytes=manifest_bytes)
        self.assertFalse(diagnostic['formal'])
        self.assertEqual(diagnostic['paired_tests'], [])
        for record in records:
            record['prover'] = 'cpu'
        self.assertFalse(analyze(records, allow_partial=True, policy_manifest_bytes=manifest_bytes)['formal'])
        with self.assertRaisesRegex(ValueError, 'CUDA'):
            checked()
        for record in records:
            record['prover'] = 'cuda'
        first_measurement = records[0]['measurement']
        original = first_measurement.copy()
        first_measurement.update(status='censored', offered_events=None, committed_events=None)
        partial = analyze(records, allow_partial=True, policy_manifest_bytes=manifest_bytes)
        self.assertFalse(partial['formal'])
        self.assertEqual(partial['statuses']['censored'], 1)
        self.assertEqual(partial['paired_tests'], [])
        first_measurement.clear()
        first_measurement.update(original)
        gas_record = next(record for record in records if record['mode'] == 'hash-on-chain')
        gas_record['measurement']['gas_samples'][0] = 1
        with self.assertRaisesRegex(ValueError, 'gas.*receipt'):
            checked()
        gas_record['measurement']['gas_samples'][0] = 1000
        gas_record['measurement']['calldata_samples'][0] = 1
        with self.assertRaisesRegex(ValueError, 'calldata.*receipt'):
            checked()
        gas_record['measurement']['calldata_samples'][0] = 320
        records[0]['measurement']['audit_samples'].append(100)
        with self.assertRaisesRegex(ValueError, 'shipment/audit'):
            checked()
        records[0]['measurement']['audit_samples'].pop()
        first = next(record for record in records if record['seed'] == 0 and record['mode_order_index'] == 0)
        first['endUnixNs'] += 200
        with self.assertRaisesRegex(ValueError, 'order|overlap'):
            checked()
        first['endUnixNs'] -= 200
        saved = records[0]['measurement'].pop('offerTimingMs')
        with self.assertRaisesRegex(ValueError, 'offer trace'):
            checked()
        records[0]['measurement']['offerTimingMs'] = saved
        records[0]["ledgerIsolation"]["freshLedger"] = False
        with self.assertRaisesRegex(ValueError,"ledgerIsolation"):checked()
        records[0]["ledgerIsolation"]["freshLedger"] = True
        records[0]["measurement"]["sourceRevision"] = "c"*40
        with self.assertRaisesRegex(ValueError,"provenance"):checked()
        records[0]["measurement"]["sourceRevision"] = "b"*40
        records[0]["measurement"]["elapsed_s"] = 10
        with self.assertRaisesRegex(ValueError, "elapsed"):
            checked()
        records[0]["measurement"]["elapsed_s"] = 3600
        records[0]["measurement"]["offered_events"] = 480
        records[0]["measurement"]["committed_events"] = 480
        with self.assertRaisesRegex(ValueError, "trusted workload"):
            checked()
        records[0]["measurement"]["offered_events"] = records[0]["measurement"]["committed_events"] = 28800
        records[-1]["measurement"]["workload_digest"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "trusted workload"):
            checked()
        records[-1]['measurement']['workload_digest'] = f"{records[-1]['seed']:064x}"
        records[0]['trustedWorkload']['pacingMaxLagMs'] = 1000
        with self.assertRaisesRegex(ValueError, 'catalog'):
            checked()


def amended_matrix(n_seeds=10):
    """Policy-v2 matrix where proof modes saturate the prover inside the paced hour."""
    trace = [[i // 64, i % 64, i * 3_599_000 // 28_799, i * 3_599_000 // 28_799] for i in range(28_800)]
    schedule_sha = hashlib.sha256(json.dumps([row[:3] for row in trace], separators=(',', ':')).encode()).hexdigest()
    shape = {"proposed": ("saturated", 30, 240), "vecro-adapted": ("saturated", 27, 200),
             "hash-on-chain": ("ok", 60, 450), "fabric-only": ("ok", 60, 450)}
    policies = [{"certificateRoot": "0x" + "11" * 32, "polygonCommitment": "0x" + "22" * 32}]
    records = []
    for seed in range(n_seeds):
        for index, mode in enumerate(MODES):
            status, epochs, lots = shape[mode]
            count = 0 if mode == "fabric-only" else epochs if mode == "proposed" else lots
            kind = "EpochAggregated" if mode == "proposed" else "TokenMinted" if mode == "vecro-adapted" else "hash"
            per_tx = (lots * 64 // epochs, lots // epochs) if mode == "proposed" else (64, 1)
            measured = {"status": status, "epochs_completed": epochs, "queue_drained": status == "ok",
                        "offered_events": 28800, "committed_events": lots * 64,
                        "offered_shipments": 450, "committed_shipments": lots,
                        "elapsed_s": (10_800 if status == "saturated" else 3600) + index * 10 + seed,
                        "offerTimingMs": trace,
                        "audit_samples": [100 + index + seed] * lots, "gas_samples": [1000] * count,
                        "calldata_samples": [320] * count,
                        "leaf_samples": [38_000 + seed] * (epochs * 8) if status == "saturated" else [],
                        "aggregate_samples": [101_000] * epochs if status == "saturated" else [],
                        "protocolVersion": 2, "verificationKind": "sp1-groth16",
                        "sourceRevision": "b" * 40, "registryManifestSHA256": "a" * 64,
                        "workload_digest": f"{seed:064x}",
                        "transactions": [receipt(kind, i, per_tx[0], per_tx[1], seed * 4 + index) for i in range(count)]}
            order = mode_order(seed).index(mode)
            records.append({"protocolVersion": 2, "registry_manifest_sha256": "a" * 64, "acceptedPolicies": policies,
                            "hardware": {"hostname": "fixture", "cpu_model": "fixture", "cpu_logical": 2, "ram_bytes": 1000,
                                         "gpu_model_driver": "fixture", "cuda_toolkit": "fixture", "os": "fixture"},
                            "ledgerIsolation": {"protocolVersion": 2, "freshLedger": True, "sourceRevision": "b" * 40,
                                                "seed": seed, "mode": mode, "computeHost": "fixture", "order": order,
                                                "namespace": f"seed-{seed}-{mode}", "runtimePath": f"/tmp/seed-{seed}-{mode}"},
                            "software": {"sp1_version": "fixture", "fabric_images": {"peer": "fixture"}, "anvil_version": "fixture"},
                            "mode_order": mode_order(seed), "mode_order_index": order, "mode": mode, "seed": seed, "np": 125,
                            "startUnixNs": 1_000_000 + seed * 1_000 + order * 100,
                            "endUnixNs": 1_000_050 + seed * 1_000 + order * 100,
                            "lambda_events_per_min": 480, "duration_min": 60, "shipment": 64, "epochs_target": 60,
                            "git_commit": "b" * 40, "gate_transaction_hash": "0x1", "prover": "cuda",
                            "trustedWorkload": {"seed": seed, "np": 125, "shipment": 64, "epoch_s": 60, "epochs": 60,
                                                "offeredEvents": 28800, "offeredShipments": 450, "digest": f"0x{seed:064x}",
                                                "scheduleSha256": schedule_sha, "pacingMaxLagMs": 125},
                            "measurement": measured})
    catalog = json.dumps({'protocolVersion': 2, 'sourceRevision': 'b' * 40, 'acceptedPolicies': policies,
                          'workloads': [records[seed * 4]['trustedWorkload'] for seed in range(n_seeds)]}).encode()
    digest = hashlib.sha256(catalog).hexdigest()
    for record in records:
        record['registry_manifest_sha256'] = record['measurement']['registryManifestSHA256'] = digest
    return records, catalog


class E3AmendedProtocolTests(unittest.TestCase):
    def setUp(self):
        self.records, self.catalog = amended_matrix()

    def analyze(self, **kwargs):
        return analyze(self.records, policy_manifest_bytes=self.catalog, protocol="amended-10seed", **kwargs)

    def test_saturated_cells_enter_amended_formal_summary_with_paired_tests(self):
        with self.assertRaisesRegex(ValueError, 'seeds|seed outside'):
            analyze(self.records, policy_manifest_bytes=self.catalog)
        result = self.analyze()
        self.assertTrue(result["formal"])
        self.assertEqual(result["protocol"], "amended-10seed")
        self.assertTrue(result["protocolAmendment"]["saturatedCellsIncluded"])
        proposed = result["modes"]["proposed"]
        self.assertEqual((proposed["n_ok"], proposed["n_saturated"]), (0, 10))
        self.assertAlmostEqual(proposed["metrics"]["completion_fraction"]["mean"], 240 / 450)
        self.assertAlmostEqual(proposed["metrics"]["gas_per_shipment"]["mean"], 30 * 1000 / 240)
        self.assertIsNone(result["modes"]["fabric-only"]["metrics"]["gas_per_shipment"])
        self.assertIsNone(result["modes"]["hash-on-chain"]["metrics"]["prover_service_s_per_shipment"])
        tests = {(row["metric"], row["left"], row["right"]): row for row in result["paired_tests"]}
        family = len(tests)
        # throughput + completion over 6 pairs, gas + calldata over 3 L1 pairs, proving over the 1 proof pair
        self.assertEqual(family, 6 + 6 + 3 + 3 + 1)
        self.assertTrue(all(row["n"] == 10 and row["bonferroni_family"] == family for row in tests.values()))
        completion = tests[("completion_fraction", "hash-on-chain", "proposed")]
        self.assertTrue(completion["significant_0_05"])
        self.assertEqual(completion["cliffs_delta"], 1.0)

    def test_amended_mode_still_rejects_tampered_or_incomplete_saturated_cells(self):
        proposed = next(r for r in self.records if r["mode"] == "proposed" and r["seed"] == 3)["measurement"]
        proposed["queue_drained"] = True
        with self.assertRaisesRegex(ValueError, 'undrained backlog'):
            self.analyze()
        proposed["queue_drained"] = False
        proposed["transactions"].pop()
        with self.assertRaisesRegex(ValueError, 'receipt per epoch|gas/calldata'):
            self.analyze()
        self.records, self.catalog = amended_matrix()
        proposed = next(r for r in self.records if r["mode"] == "proposed" and r["seed"] == 3)["measurement"]
        proposed["audit_samples"].pop()
        with self.assertRaisesRegex(ValueError, 'shipment/audit'):
            self.analyze()
        self.records, self.catalog = amended_matrix()
        proposed = next(r for r in self.records if r["mode"] == "proposed" and r["seed"] == 3)["measurement"]
        proposed.pop("offerTimingMs")
        with self.assertRaisesRegex(ValueError, 'offer trace'):
            self.analyze()
        self.records, self.catalog = amended_matrix()
        self.records[0]["measurement"].update(status="censored")
        with self.assertRaisesRegex(ValueError, 'measured paired seeds'):
            self.analyze()
        self.records, self.catalog = amended_matrix()
        self.records.pop()
        with self.assertRaisesRegex(ValueError, 'measured paired seeds'):
            self.analyze()

    def test_amended_mode_rejects_seeds_beyond_the_declared_ten(self):
        records, catalog = amended_matrix(11)
        with self.assertRaisesRegex(ValueError, 'seed outside 0..9'):
            analyze(records, policy_manifest_bytes=catalog, protocol="amended-10seed")


if __name__ == "__main__":
    unittest.main()
