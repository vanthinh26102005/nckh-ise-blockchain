import hashlib
import json
import tempfile
import unittest
from unittest.mock import patch
import subprocess
import sys
from pathlib import Path

import e2_real_analyze as analyzer
from e4_preflight import FABRIC_CONTAINERS


def complete_fixture(seeds=30, lots_per_seed=450):
    pair = {"certificateRoot": "0x" + "11" * 32, "polygonCommitment": "0x" + "22" * 32}
    workload = [{"seed": seed, "scheduledEvents": lots_per_seed * 64,
                 "scheduledLots": lots_per_seed, "scheduleSha256": "a" * 64,
                 "lastScheduledAtMs": 3_599_000, "policy": pair}
                for seed in range(1, seeds + 1)]
    manifest = {"protocolVersion": 2, "runId": 1, "leafProgramVKey": "0x" + "33" * 32,
                "sourceRevision":"b"*40,"sourceDirty":False,"validationKind":"formal",
                "lambdaEventsPerMin": 480.0, "durationMin": 60.0, "seeds": seeds,
                "acceptedPolicies": [pair], "workloadSeeds": workload}
    raw_manifest = json.dumps(manifest).encode()
    preflight={"kind":"e2_preflight","protocolVersion":2,"sourceRevision":"b"*40,"computeHost":"fixture",
        "hardware":{"hostname":"fixture","cpu_model":"fixture","cpu_logical":8,"ram_bytes":1000000,"gpu_model_driver":"fixture","cuda_toolkit":"fixture","os":"fixture"},
        "topology":{"fabricContainers":{name:{"id":"fixture","image":"fixture"} for name in FABRIC_CONTAINERS},"anvilChainId":"0x7a69","anvilClientVersion":"fixture"},
        "software":{"sp1_version":"6.3.1","rustc":"fixture","cargo":"fixture"},
        "fabricGateway":"http://127.0.0.1:8080","anvilRpc":"http://127.0.0.1:8545","anchorServer":"http://127.0.0.1:8546"}
    rows = [{"kind": "run", "protocolVersion": 2, "policyVersion": 2, "runId": 1,
             "validationKind":"formal",
             "sourceRevision": "b" * 40, "sourceDirty": False, "mode": "poisson-paced", "prover": "cuda", "lambdaEventsPerMin": 480.0,
             "durationMin": 60.0, "seeds": seeds, "registry_manifest_sha256": hashlib.sha256(raw_manifest).hexdigest(),
             "queueCapacity": 8, "acceptedPolicies": [pair]}, {"kind": "setup", "runId": 1, "policyProgramVKey": manifest["leafProgramVKey"]}]
    rows[0].update(preflight=preflight,computeHost="fixture",sp1SdkVersion="6.3.1",
        preflightRecordSHA256=hashlib.sha256(json.dumps(preflight,separators=(",",":"),sort_keys=True).encode()).hexdigest())
    for plan in workload:
        seed = plan["seed"]
        rows.append({"kind": "seed_plan", "runId": 1, **{key: val for key, val in plan.items() if key != "policy"}})
        rows.append({"kind": "registry", "runId": 1, "seed": seed, **pair})
        for ordinal in range(1, lots_per_seed + 1):
            tx_hash = "0x" + f"{seed * 1000 + ordinal:064x}"
            rows.append({"kind": "lot", "runId": 1, "seed": seed, "lotId": 1_000_000_000 + seed * 1_000_000 + ordinal,
                         "status": "ok", "eventCount": 64, "fabricAcknowledgementToReceiptMs": float(ordinal),
                         "transactionHash": tx_hash, "gasUsed": "100000",
                         "protocolVersion": 2, "verificationKind": "sp1-groth16", "policyValid": True,
                         "receipt": {"protocolVersion": 2, "verificationKind": "sp1-groth16", "policyValid": True,
                                     "status": 1, "transactionHash": tx_hash, "gasUsed": "100000", **pair},
                         "fabricReadback":True, **pair})
        rows.append({"kind": "seed_terminal", "runId": 1, "seed": seed, "status": "complete",
                     "scheduledEvents": lots_per_seed * 64, "scheduledLots": lots_per_seed,
                     "offeredEvents": lots_per_seed * 64, "offeredLots": lots_per_seed,
                     "committedEvents": lots_per_seed * 64, "committedLots": lots_per_seed,
                     "readbackEvents": lots_per_seed * 64, "readbackLots": lots_per_seed,
                     "queuedLots": lots_per_seed, "receivedLots": lots_per_seed, "provedLots": lots_per_seed,
                     "provedEvents": lots_per_seed * 64, "anchoredLots": lots_per_seed, "anchoredEvents": lots_per_seed * 64,
                     "saturatedLots": 0, "maxQueueDepth": 8, "failure": None, "durationSec": 3601.0,
                     "producerDurationSec": 3599.1, "lastOfferedAtMs": 3599000})
    rows.append({"kind": "summary", "runId": 1, "status": "complete"})
    return rows, manifest, raw_manifest


def complete_pacing_fixture():
    rows, manifest, _ = complete_fixture()
    n = manifest["workloadSeeds"][0]["scheduledEvents"]
    trace = [[i // 64 + 1, i * 3599000 // (n - 1), i * 3599000 // (n - 1)] for i in range(n)]
    schedule = [{"ordinal": k + 1, "ingestAtMs": [row[1] for row in trace[k * 64:(k + 1) * 64]]}
                for k in range(n // 64)]
    digest = hashlib.sha256(json.dumps(schedule, separators=(",", ":"), sort_keys=True).encode()).hexdigest()
    manifest["pacingMaxLagMs"] = 1000
    rows[0]["pacingMaxLagMs"] = 1000
    for item in manifest["workloadSeeds"]:
        item["scheduleSha256"] = digest
    for row in rows:
        if row.get("kind") == "seed_plan":
            row["scheduleSha256"] = digest
        elif row.get("kind") == "seed_terminal":
            row["offeredTimingMs"] = trace
    raw = json.dumps(manifest).encode()
    rows[0]["registry_manifest_sha256"] = hashlib.sha256(raw).hexdigest()
    return rows, manifest, raw


def local_fixture():
    rows, manifest, _ = complete_fixture(seeds=1, lots_per_seed=1)
    run = rows[0]
    run.update(validationKind="local-smoke", mode="accelerated-pilot", prover="cpu",
               lambdaEventsPerMin=16.0, durationMin=1.0)
    preflight = run["preflight"]
    preflight.update(validationKind="local-smoke", prover="cpu",
                     gpuUnavailableReason="CPU-only local smoke")
    preflight["hardware"].update(gpu_model_driver="N/A", cuda_toolkit="N/A")
    run["preflightRecordSHA256"] = hashlib.sha256(json.dumps(preflight,separators=(",",":"),sort_keys=True).encode()).hexdigest()
    manifest.update(validationKind="local-smoke", lambdaEventsPerMin=16.0, durationMin=1.0)
    manifest["workloadSeeds"][0].update(scheduledEvents=9, lastScheduledAtMs=55000)
    plan = next(row for row in rows if row.get("kind") == "seed_plan")
    plan.update(scheduledEvents=9, lastScheduledAtMs=55000)
    lot = next(row for row in rows if row.get("kind") == "lot")
    lot["eventCount"] = 9
    terminal = next(row for row in rows if row.get("kind") == "seed_terminal")
    for key in ("scheduledEvents","offeredEvents","committedEvents","readbackEvents","provedEvents","anchoredEvents"):
        terminal[key] = 9
    terminal["producerDurationSec"] = 1.0
    raw_manifest = json.dumps(manifest).encode()
    run["registry_manifest_sha256"] = hashlib.sha256(raw_manifest).hexdigest()
    return rows, manifest, raw_manifest


class E2AccountingTests(unittest.TestCase):
    def test_missing_plan_terminal_cannot_override_trusted_schedule(self):
        rows, manifest, _ = complete_fixture(seeds=1, lots_per_seed=1)
        rows = [row for row in rows if row['kind'] != 'seed_plan']
        manifest['workloadSeeds'][0].update(scheduledLots=2, scheduledEvents=128)
        raw = json.dumps(manifest).encode()
        rows[0]['registry_manifest_sha256'] = hashlib.sha256(raw).hexdigest()
        with self.assertRaisesRegex(ValueError, 'trusted.*schedule'):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw,
                                     expected_seeds=1, allow_partial=True)

    def test_setup_failure_retains_trusted_planned_denominator(self):
        rows, manifest, raw = complete_fixture(seeds=1, lots_per_seed=1)
        terminal = next(row for row in rows if row['kind'] == 'seed_terminal')
        for key in ('scheduledLots', 'scheduledEvents', 'offeredLots', 'offeredEvents',
                    'committedLots', 'committedEvents', 'readbackLots', 'readbackEvents',
                    'queuedLots', 'receivedLots', 'provedLots', 'provedEvents',
                    'anchoredLots', 'anchoredEvents', 'saturatedLots'):
            terminal[key] = 0
        terminal.update(status='failed', failure='setup failed')
        rows = [row for row in rows if row['kind'] not in ('setup', 'seed_plan', 'lot', 'registry')]
        rows[-1].update(status='failed', failureStage='setup')
        result = analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw,
                                          expected_seeds=1, allow_partial=True)
        self.assertEqual(result['aggregate']['scheduledLots'], 1)
        self.assertEqual(result['aggregate']['completionRate'], 0.0)
        self.assertFalse(result['formalComplete'])
        self.assertTrue(any('setup' in reason for reason in result['nonformalReasons']))

    def test_observed_lots_cannot_exceed_trusted_schedule(self):
        rows, manifest, _ = complete_fixture(seeds=1, lots_per_seed=2)
        rows = [row for row in rows if row['kind'] not in ('seed_plan', 'seed_terminal')]
        manifest['workloadSeeds'][0].update(scheduledLots=1, scheduledEvents=64)
        raw = json.dumps(manifest).encode()
        rows[0]['registry_manifest_sha256'] = hashlib.sha256(raw).hexdigest()
        with self.assertRaisesRegex(ValueError, 'exceed'):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw,
                                     expected_seeds=1, allow_partial=True)

    def test_missing_plan_does_not_infer_completion_from_observed_lots(self):
        rows, manifest, raw = complete_fixture(seeds=1, lots_per_seed=1)
        rows = [row for row in rows if row['kind'] not in ('seed_plan', 'seed_terminal')]
        result = analyzer.analyze_records(rows, expected_seeds=1, allow_partial=True)
        self.assertFalse(result['formalComplete'])
        self.assertIsNone(result['perSeed']['1']['scheduledLots'])
        self.assertIsNone(result['perSeed']['1']['completionRate'])
        self.assertIsNone(result['aggregate']['completionRate'])
        trusted = analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw,
                                           expected_seeds=1, allow_partial=True)
        self.assertEqual(trusted['perSeed']['1']['scheduledLots'], 1)
        self.assertEqual(trusted['aggregate']['completionRate'], 1.0)
        self.assertFalse(trusted['formalComplete'])
        self.assertIsNone(analyzer.summarize([], 0, 0)['completionRate'])
        self.assertIsNone(analyzer.summarize([], 0, 0)['saturationRate'])

    def test_cpu_prover_cannot_be_formal_gpu_evidence(self):
        rows, manifest, raw = complete_pacing_fixture()
        rows[0]['prover'] = 'cpu'
        result = analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw, allow_partial=True)
        self.assertFalse(result['formalComplete'])
        self.assertTrue(any('CUDA' in reason for reason in result['nonformalReasons']))

    def test_seed_interval_uses_ten_thousand_bootstrap_draws(self):
        values = {"1": {"medianMs": 1, "p95Ms": None, "p99Ms": None},
                  "2": {"medianMs": 3, "p95Ms": None, "p99Ms": None}}
        with patch.object(analyzer.random, "Random") as random_class:
            random_class.return_value.choices.side_effect = lambda population, k: population
            result = analyzer.seed_confidence_intervals(values)
        self.assertEqual(random_class.return_value.choices.call_count, 10_000)
        self.assertEqual(result["medianMs"], [2, 2])

    def test_receipts_are_consistent_and_not_reused(self):
        rows, manifest, raw = local_fixture()
        lot = next(row for row in rows if row.get("kind") == "lot")
        lot["receipt"]["status"] = 0
        with self.assertRaisesRegex(ValueError, "receipt"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw,
                                     expected_seeds=1, allow_partial=True)
        rows, manifest, raw = complete_fixture(seeds=1, lots_per_seed=2)
        lots = [row for row in rows if row.get("kind") == "lot"]
        lots[1]["transactionHash"] = lots[0]["transactionHash"]
        lots[1]["receipt"]["transactionHash"] = lots[0]["transactionHash"]
        with self.assertRaisesRegex(ValueError, "transaction.*repeat"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw,
                                     expected_seeds=1, allow_partial=True)

    def test_saturation_accounting_requires_complete_paced_workload(self):
        rows, manifest, raw = complete_pacing_fixture()
        lot = next(row for row in rows if row.get("kind") == "lot")
        lot.update(status="failed", failureStage="queue_saturated", error="full")
        terminal = next(row for row in rows if row.get("kind") == "seed_terminal")
        terminal.update(status="partial", anchoredLots=449, anchoredEvents=449 * 64,
                        provedLots=449, provedEvents=449 * 64, queuedLots=449,
                        receivedLots=449, saturatedLots=1)
        rows[-1]["status"] = "partial"
        result = analyzer.analyze_records(rows, policy_manifest=manifest,
                                          policy_manifest_bytes=raw, allow_partial=True)
        self.assertFalse(result["formalComplete"])
        self.assertTrue(result["saturationAccountingComplete"])
        trace = terminal.pop("offeredTimingMs")
        result = analyzer.analyze_records(rows, policy_manifest=manifest,
                                          policy_manifest_bytes=raw, allow_partial=True)
        self.assertFalse(result["saturationAccountingComplete"])
        terminal["offeredTimingMs"] = trace
        lot["failureStage"] = "anchor"
        terminal["saturatedLots"] = 0
        result = analyzer.analyze_records(rows, policy_manifest=manifest,
                                          policy_manifest_bytes=raw, allow_partial=True)
        self.assertFalse(result["saturationAccountingComplete"])

    def test_measured_saturation_protocol_is_formal_only_with_complete_accounting(self):
        rows, manifest, raw = complete_pacing_fixture()
        lot = next(row for row in rows if row.get("kind") == "lot")
        lot.update(status="failed", failureStage="queue_saturated", error="full")
        terminal = next(row for row in rows if row.get("kind") == "seed_terminal")
        terminal.update(status="partial", anchoredLots=449, anchoredEvents=449 * 64,
                        provedLots=449, provedEvents=449 * 64, queuedLots=449,
                        receivedLots=449, saturatedLots=1)
        rows[-1]["status"] = "partial"
        with self.assertRaisesRegex(ValueError, "not formal E2 evidence"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw)
        result = analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw,
                                          protocol="measured-saturation")
        self.assertTrue(result["formalComplete"])
        self.assertEqual(result["evidenceClass"], "formal-saturated")
        self.assertEqual(result["nonformalReasons"], [])
        self.assertTrue(result["saturationFindings"])
        self.assertIsNotNone(result["protocolAmendment"])
        self.assertEqual(result["aggregate"]["saturatedLots"], 1)
        lot["failureStage"] = "anchor"
        terminal["saturatedLots"] = 0
        with self.assertRaisesRegex(ValueError, "not formal E2 evidence"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw,
                                     protocol="measured-saturation")

    def test_measured_saturation_protocol_keeps_unsaturated_run_formal(self):
        rows, manifest, raw = complete_pacing_fixture()
        result = analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw,
                                          protocol="measured-saturation")
        self.assertEqual(result["evidenceClass"], "formal")
        self.assertIsNone(result["protocolAmendment"])
        with self.assertRaisesRegex(ValueError, "unknown E2 protocol"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw, protocol="x")

    def test_formal_lot_ids_match_trusted_schedule_ordinals(self):
        rows, manifest, raw = complete_pacing_fixture()
        lot = next(row for row in rows if row.get("kind") == "lot")
        lot["lotId"] += 500_000
        with self.assertRaisesRegex(ValueError, "schedule.*lot|lot.*schedule"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw)

    def test_formal_run_without_offer_trace_cannot_be_formal(self):
        rows, manifest, raw = complete_fixture()
        with self.assertRaisesRegex(ValueError, "pacing"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw)

    def test_concurrent_trace_accepts_nonmonotonic_actual_times_only_with_bound_mode(self):
        rows, manifest, _ = complete_pacing_fixture()
        rows[0]["producerMode"] = manifest["producerMode"] = "event-concurrent-v2"
        terminal = next(row for row in rows if row.get("kind") == "seed_terminal")
        trace = [item.copy() for item in terminal["offeredTimingMs"]]
        trace[63][2] = trace[64][2] + 1
        terminal["offeredTimingMs"] = trace
        raw = json.dumps(manifest).encode()
        rows[0]["registry_manifest_sha256"] = hashlib.sha256(raw).hexdigest()
        result = analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw, allow_partial=True)
        self.assertFalse(result["formalComplete"])
        self.assertIn("concurrent producer is not yet validated for formal E2", result["nonformalReasons"])
        trace[63][2] = 3_600_000
        terminal["lastOfferedAtMs"] = 3_600_000
        result = analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw, allow_partial=True)
        self.assertTrue(any("exceeds the workload horizon" in reason for reason in result["nonformalReasons"]))
        self.assertTrue(any("exceeds its declared limit" in reason for reason in result["nonformalReasons"]))
        manifest.pop("producerMode")
        raw = json.dumps(manifest).encode()
        rows[0]["registry_manifest_sha256"] = hashlib.sha256(raw).hexdigest()
        with self.assertRaisesRegex(ValueError, "producer mode"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw, allow_partial=True)

    def concurrent_formal_fixture(self):
        rows, manifest, _ = complete_pacing_fixture()
        rows[0]["producerMode"] = manifest["producerMode"] = "event-concurrent-v2"
        raw = json.dumps(manifest).encode()
        rows[0]["registry_manifest_sha256"] = hashlib.sha256(raw).hexdigest()
        return rows, manifest, raw

    def paced_pilot_report(self, run):
        header = dict(run, runId=7, durationMin=1, seeds=1)
        return {"formalComplete": False, "evidenceClass": "nonformal-partial",
                "nonformalReasons": [analyzer.CONCURRENT_REASON, analyzer.WORKLOAD_REASON],
                "run": header, "aggregate": {"anchoredLots": 3},
                "perSeed": {"1": {"pacing": {"offers": 480, "maxOfferLagMs": 40, "earlyOffers": 0}}}}

    def test_reviewed_paced_pilot_validates_concurrent_producer(self):
        rows, manifest, raw = self.concurrent_formal_fixture()
        pilot = self.paced_pilot_report(rows[0])
        result = analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw,
                                          producer_validation=pilot)
        self.assertTrue(result["formalComplete"])
        self.assertEqual(result["producerValidation"]["pilotRunId"], 7)
        self.assertEqual(result["producerValidation"]["pilotMaxOfferLagMs"], 40)

    def test_producer_validation_rejects_unsuitable_pilots(self):
        rows, manifest, raw = self.concurrent_formal_fixture()
        mutations = [
            lambda p: p["run"].update(sourceRevision="c" * 40),
            lambda p: p["run"].update(computeHost="other"),
            lambda p: p["run"].update(mode="accelerated-pilot"),
            lambda p: p["run"].update(prover="cpu"),
            lambda p: p["run"].update(pacingMaxLagMs=2000),
            lambda p: p["nonformalReasons"].append("seed 1: actual offer pacing exceeds its declared limit"),
            lambda p: p["aggregate"].update(anchoredLots=0),
            lambda p: p["perSeed"]["1"]["pacing"].update(maxOfferLagMs=1001),
            lambda p: p["perSeed"]["1"]["pacing"].update(earlyOffers=1),
            lambda p: p.update(formalComplete=True),
        ]
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                pilot = self.paced_pilot_report(rows[0])
                mutate(pilot)
                with self.assertRaisesRegex(ValueError, "producer validation"):
                    analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw,
                                             producer_validation=pilot)

    def test_saturated_pilot_validates_producer_only_with_complete_accounting(self):
        rows, manifest, raw = self.concurrent_formal_fixture()
        pilot = self.paced_pilot_report(rows[0])
        pilot["nonformalReasons"] += ["run summary reports incomplete workload",
                                      "seed 1: failed, saturated or incomplete lots"]
        pilot["saturationAccountingComplete"] = True
        result = analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw,
                                          producer_validation=pilot)
        self.assertTrue(result["formalComplete"])
        pilot["saturationAccountingComplete"] = False
        with self.assertRaisesRegex(ValueError, "producer validation"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw,
                                     producer_validation=pilot)

    def test_saturated_pilot_report_accounts_saturation(self):
        rows, manifest, raw = self.concurrent_formal_fixture()
        lot = next(row for row in rows if row.get("kind") == "lot")
        lot.update(status="failed", failureStage="queue_saturated", error="full")
        terminal = next(row for row in rows if row.get("kind") == "seed_terminal")
        terminal.update(status="partial", anchoredLots=449, anchoredEvents=449 * 64,
                        provedLots=449, provedEvents=449 * 64, queuedLots=449,
                        receivedLots=449, saturatedLots=1)
        rows[-1]["status"] = "partial"
        result = analyzer.analyze_records(rows, policy_manifest=manifest,
                                          policy_manifest_bytes=raw, allow_partial=True)
        self.assertIn(analyzer.CONCURRENT_REASON, result["nonformalReasons"])
        self.assertTrue(result["saturationAccountingComplete"])

    def test_producer_validation_cannot_hide_other_formal_gaps(self):
        rows, manifest, raw = self.concurrent_formal_fixture()
        pilot = self.paced_pilot_report(rows[0])
        terminal = next(row for row in rows if row.get("kind") == "seed_terminal")
        terminal["offeredTimingMs"] = [[o, due, max(actual, 1500)] for o, due, actual in terminal["offeredTimingMs"]]
        with self.assertRaisesRegex(ValueError, "pacing"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw,
                                     producer_validation=pilot)

    def test_late_offer_within_horizon_cannot_be_formal(self):
        rows, manifest, raw = complete_pacing_fixture()
        terminal = next(row for row in rows if row.get("kind") == "seed_terminal")
        terminal["offeredTimingMs"] = [[ordinal, due, max(actual, 1500)]
                                       for ordinal, due, actual in terminal["offeredTimingMs"]]
        with self.assertRaisesRegex(ValueError, "pacing"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw)

    def test_offer_at_exclusive_horizon_cannot_be_formal(self):
        rows, manifest, raw = complete_pacing_fixture()
        terminal = next(row for row in rows if row.get("kind") == "seed_terminal")
        trace = [item.copy() for item in terminal["offeredTimingMs"]]
        trace[-1][2] = 3_600_000
        terminal["offeredTimingMs"] = trace
        terminal["lastOfferedAtMs"] = 3_600_000
        with self.assertRaisesRegex(ValueError, "pacing"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw)

    def test_uncommitted_pacing_threshold_cannot_be_formal(self):
        rows, manifest, raw = complete_pacing_fixture()
        rows[0]["pacingMaxLagMs"] = 500
        with self.assertRaisesRegex(ValueError, "pacing"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw)

    def test_early_offer_cannot_be_formal(self):
        rows, manifest, raw = complete_pacing_fixture()
        terminal = next(row for row in rows if row.get("kind") == "seed_terminal")
        trace = [item.copy() for item in terminal["offeredTimingMs"]]
        trace[1][2] -= 1
        terminal["offeredTimingMs"] = trace
        with self.assertRaisesRegex(ValueError, "pacing"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw)

    def test_invalid_lag_limit_cannot_be_formal(self):
        rows, manifest, raw = complete_pacing_fixture()
        rows[0]["pacingMaxLagMs"] = True
        with self.assertRaisesRegex(ValueError, "pacing"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw)
    def test_actual_offer_trace_reports_lateness(self):
        rows, manifest, raw = local_fixture()
        terminal = next(row for row in rows if row.get("kind") == "seed_terminal")
        terminal["offeredTimingMs"] = [[1, i, i] for i in range(8)] + [[1, 8, 500]]
        terminal["lastOfferedAtMs"] = 500
        schedule = [{"ingestAtMs": list(range(9)), "ordinal": 1}]
        digest = hashlib.sha256(json.dumps(schedule, separators=(",", ":"), sort_keys=True).encode()).hexdigest()
        next(row for row in rows if row.get("kind") == "seed_plan")["scheduleSha256"] = digest
        manifest["workloadSeeds"][0]["scheduleSha256"] = digest
        raw = json.dumps(manifest).encode()
        rows[0]["registry_manifest_sha256"] = hashlib.sha256(raw).hexdigest()
        result = analyzer.analyze_records(rows, policy_manifest=manifest,
                                          policy_manifest_bytes=raw, expected_seeds=1, allow_partial=True)
        self.assertEqual(result["perSeed"]["1"]["pacing"]["maxOfferLagMs"], 492)

    def test_actual_offer_trace_must_match_offer_count(self):
        rows, manifest, raw = local_fixture()
        terminal = next(row for row in rows if row.get("kind") == "seed_terminal")
        terminal["offeredTimingMs"] = [[0, 0]]
        with self.assertRaisesRegex(ValueError, "offer timing"):
            analyzer.analyze_records(rows, policy_manifest=manifest,
                                     policy_manifest_bytes=raw, expected_seeds=1, allow_partial=True)

    def test_offer_trace_must_match_trusted_schedule(self):
        rows, manifest, raw = local_fixture()
        terminal = next(row for row in rows if row.get("kind") == "seed_terminal")
        terminal["offeredTimingMs"] = [[1, i, i] for i in range(9)]
        terminal["lastOfferedAtMs"] = 8
        with self.assertRaisesRegex(ValueError, "offer timing.*schedule"):
            analyzer.analyze_records(rows, policy_manifest=manifest,
                                     policy_manifest_bytes=raw, expected_seeds=1, allow_partial=True)
    def test_event_offered_after_workload_horizon_cannot_be_formal(self):
        rows, manifest, raw = complete_fixture()
        for row in rows:
            if row.get("kind") == "seed_terminal":
                row["lastOfferedAtMs"] = 36000000
        with self.assertRaisesRegex(ValueError, "pacing"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw)

    def test_missing_actual_offer_time_cannot_be_formal(self):
        rows, manifest, raw = complete_fixture()
        for row in rows:
            if row.get("kind") == "seed_terminal":
                row.pop("lastOfferedAtMs")
        with self.assertRaisesRegex(ValueError, "pacing"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw)

    def test_post_offer_work_may_finish_after_workload_horizon(self):
        rows, manifest, raw = complete_pacing_fixture()
        for row in rows:
            if row.get("kind") == "seed_terminal":
                row["producerDurationSec"] = 36000.0
        result = analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw)
        self.assertTrue(result["formalComplete"])
    def test_local_cpu_smoke_passes_only_local_gate(self):
        rows, manifest, raw = local_fixture()
        result = analyzer.analyze_records(rows, policy_manifest=manifest,
                                          policy_manifest_bytes=raw, expected_seeds=1, allow_partial=True)
        self.assertEqual(result["evidenceClass"], "local-smoke")
        self.assertTrue(result["localComplete"])
        self.assertFalse(result["formalComplete"])
        with self.assertRaisesRegex(ValueError, "never formal"):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw,
                                     expected_seeds=1)
        with self.assertRaisesRegex(ValueError, "formal GPU gate"):
            analyzer.validate_preflight_record(rows[0]["preflight"])

    def test_local_missing_terminal_and_source_mismatch_are_rejected(self):
        rows, manifest, raw = local_fixture()
        partial = [row for row in rows if row.get("kind") != "seed_terminal"]
        result = analyzer.analyze_records(partial, policy_manifest=manifest,
                                          policy_manifest_bytes=raw, expected_seeds=1, allow_partial=True)
        self.assertFalse(result["localComplete"])
        rows[0]["sourceRevision"] = "c"*40
        with self.assertRaises(ValueError):
            analyzer.analyze_records(rows, policy_manifest=manifest,
                                     policy_manifest_bytes=raw, expected_seeds=1, allow_partial=True)

    def test_success_cannot_claim_a_lot_without_fabric_readback(self):
        rows, manifest, raw = local_fixture()
        lot = next(row for row in rows if row.get("kind") == "lot")
        lot.pop("fabricReadback")
        with self.assertRaisesRegex(ValueError, "readback evidence"):
            analyzer.analyze_records(rows, policy_manifest=manifest,
                                     policy_manifest_bytes=raw, expected_seeds=1, allow_partial=True)

    def test_complete_formal_run_reports_p99_and_seed_bootstrap_interval(self):
        rows, manifest, raw = complete_pacing_fixture()
        result = analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw)
        self.assertEqual(result.get("evidenceClass"), "formal")
        self.assertEqual(result["aggregate"]["completionRate"], 1.0)
        self.assertEqual(result["aggregate"]["p99Ms"], 446.0)
        self.assertEqual(result["perSeed"]["1"]["p99Ms"], 445.51)
        self.assertEqual(result["seedStatisticCI95Ms"]["medianMs"], [225.5, 225.5])
        self.assertIn("10000 percentile bootstrap", result["confidenceIntervalMethod"])

    def test_failed_and_saturated_lots_remain_in_completion_denominator(self):
        rows, manifest, raw = complete_fixture(seeds=1, lots_per_seed=2)
        lot = next(row for row in rows if row.get("kind") == "lot")
        lot.update(status="failed", failureStage="queue_saturated", error="full")
        lot.pop("fabricAcknowledgementToReceiptMs")
        terminal = next(row for row in rows if row.get("kind") == "seed_terminal")
        terminal.update(status="partial", anchoredLots=1, anchoredEvents=64,
                        provedLots=1, provedEvents=64, queuedLots=1, receivedLots=1, saturatedLots=1)
        rows[-1]["status"] = "partial"
        result = analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw, allow_partial=True)
        self.assertEqual(result["evidenceClass"], "nonformal-partial")
        self.assertEqual(result["aggregate"]["completionRate"], 0.5)
        self.assertEqual(result["aggregate"]["saturationRate"], 0.5)
        self.assertEqual(result["aggregate"]["failedLots"], 1)
        with self.assertRaises(ValueError):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw)

    def test_missing_terminal_truncation_and_low_volume_cannot_be_formal(self):
        rows, manifest, raw = complete_fixture(seeds=1, lots_per_seed=2)
        with self.assertRaises(ValueError):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw)
        rows = [row for row in rows if row.get("kind") != "seed_terminal"]
        result = analyzer.analyze_records(rows, allow_partial=True)
        self.assertEqual(result["evidenceClass"], "nonformal-partial")
        self.assertIn("missing seed terminal", " ".join(result["nonformalReasons"]))

    def test_duplicate_ids_counter_lies_and_wrong_manifest_are_rejected(self):
        rows, manifest, raw = complete_fixture(seeds=1, lots_per_seed=2)
        terminal = next(row for row in rows if row.get("kind") == "seed_terminal")
        terminal["anchoredLots"] = 1
        with self.assertRaises(ValueError):
            analyzer.analyze_records(rows, allow_partial=True)
        rows, _, _ = complete_fixture(seeds=1, lots_per_seed=2)
        lots = [row for row in rows if row.get("kind") == "lot"]
        lots[1]["lotId"] = lots[0]["lotId"]
        with self.assertRaises(ValueError):
            analyzer.analyze_records(rows, allow_partial=True)
        rows, manifest, raw = complete_fixture(seeds=1, lots_per_seed=2)
        with self.assertRaises(ValueError):
            analyzer.analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw + b" ", allow_partial=True)

    def test_cli_keeps_existing_report_and_emits_explicit_partial_status(self):
        rows, manifest, raw = complete_fixture(seeds=1, lots_per_seed=2)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw_path, manifest_path, report_path = root / "raw.jsonl", root / "policy.json", root / "report.json"
            raw_path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            manifest_path.write_bytes(raw)
            command = [sys.executable, str(Path(analyzer.__file__)), "--raw", str(raw_path),
                       "--policy-manifest", str(manifest_path), "--out", str(report_path), "--allow-partial"]
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 0)
            before = report_path.read_bytes()
            self.assertEqual(json.loads(before)["evidenceClass"], "nonformal-partial")
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
            self.assertEqual(report_path.read_bytes(), before)

    def test_preflight_host_revision_topology_disagreement_is_rejected(self):
        rows,manifest,raw=complete_fixture(seeds=1,lots_per_seed=2)
        rows[0]["computeHost"]="another-node"
        with self.assertRaisesRegex(ValueError,"preflight provenance"):
            analyzer.analyze_records(rows,allow_partial=True)
        rows[0]["computeHost"]="fixture"
        rows[0]["preflight"]["topology"]["fabricContainers"].pop(FABRIC_CONTAINERS[0])
        with self.assertRaisesRegex(ValueError,"observed"):
            analyzer.analyze_records(rows,allow_partial=True)


if __name__ == "__main__":
    unittest.main()
