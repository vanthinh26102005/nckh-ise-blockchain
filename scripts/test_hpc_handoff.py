"""Offline checks: no Slurm submission, Docker stack or proof generation."""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import hpc_jobs


class Handoff(unittest.TestCase):
    def test_failed_runner_creates_real_partial_analysis(self):
        from hpc_run import run_measurements, step
        from test_e2_real_analyze import local_fixture
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            rows, _, manifest = local_fixture()
            raw, policy = out / 'e2-raw.jsonl', out / 'e2-policy.json'
            raw.write_text(''.join(json.dumps(row) + '\n' for row in rows))
            policy.write_bytes(manifest)
            runner = out / 'e2_real_benchmark'
            runner.write_text('#!/bin/sh\nexit 1\n')
            runner.chmod(0o700)
            commands = [step([runner, '--out', raw]), step([
                'python3', 'scripts/e2_real_analyze.py', '--raw', raw, '--policy-manifest', policy,
                '--out', out / 'e2-analysis.json', '--expected-seeds', 1,
            ])]
            with self.assertRaises(subprocess.CalledProcessError):
                run_measurements(commands, dict(os.environ), 'e2-paced-pilot')
            result = json.loads((out / 'e2-analysis-partial.json').read_text())
            self.assertFalse(result['formalComplete'])
            self.assertEqual(result['evidenceClass'], 'local-smoke')
            self.assertFalse((out / 'e2-analysis.json').exists())
            (out / 'e2-analysis-partial.json').unlink()
            raw.write_text('{truncated')
            with self.assertRaises(subprocess.CalledProcessError) as caught:
                run_measurements(commands, dict(os.environ), 'e2-paced-pilot')
            self.assertEqual(caught.exception.returncode, 1)
            self.assertFalse((out / 'e2-analysis-partial.json').exists())

    def test_failed_e2_runner_preserves_failure_and_analyzes_existing_raw(self):
        from hpc_run import plan, run_measurements
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            c = self.config()
            c['pacing_max_lag_ms'] = 125
            commands = plan(c, 'e2-paced-pilot', out, 'a' * 40)['measure']
            raw = out / 'e2-raw.jsonl'
            raw.write_text('{}\n')
            failure = subprocess.CalledProcessError(1, 'runner')
            def execute(command, env):
                if command['argv'][0].endswith('/e2_real_benchmark'):
                    raise failure
            with patch('hpc_run.run_step', side_effect=execute) as execute_step:
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    run_measurements(commands, {}, 'e2-paced-pilot')
            self.assertIs(caught.exception, failure)
            analysis = execute_step.call_args_list[-1].args[0]['argv']
            self.assertIn('--allow-partial', analysis)
            self.assertEqual(analysis[analysis.index('--out') + 1], str(out / 'e2-analysis-partial.json'))
            def fail_both(command, env):
                if command['argv'][0].endswith('/e2_real_benchmark'):
                    raise failure
                if command['argv'][:2] == ['python3', 'scripts/e2_real_analyze.py']:
                    raise subprocess.CalledProcessError(2, 'analyzer')
            with patch('hpc_run.run_step', side_effect=fail_both):
                with self.assertRaises(subprocess.CalledProcessError) as caught:
                    run_measurements(commands, {}, 'e2-paced-pilot')
            self.assertIs(caught.exception, failure)
            raw.unlink()
            with patch('hpc_run.run_step', side_effect=execute) as execute_step:
                with self.assertRaises(subprocess.CalledProcessError):
                    run_measurements(commands, {}, 'e2-paced-pilot')
            self.assertFalse(any(call.args[0]['argv'][:2] == ['python3', 'scripts/e2_real_analyze.py']
                                 for call in execute_step.call_args_list))

    def config(self):
        return dict(partition="verified", account=None, qos="mig2-35", gres="gpu:1",
                    time="01:00:00", container_runtime="docker", compute_host="gpu-node",
                    cpus=4, memory_gib=64, prover="cuda", concurrency=1,
                    anvil_image="ghcr.io/foundry-rs/foundry:stable", epoch_base=700001,
                    e1_mode="base", credential_depth=16, e3_seed=0, e3_mode="fabric-only",
                    e4_phase="screening", e4_plan_index=0, wall_time_s=7200, pacing_max_lag_ms=125)

    def test_full_catalog_binds_pacing_limit_to_each_workload(self):
        from hpc_run import plan
        c = self.config()
        c.pop('pacing_max_lag_ms')
        with self.assertRaisesRegex(ValueError, 'pacing'):
            plan(c, 'prepare', Path('/external/output'), 'a' * 40)
        c['pacing_max_lag_ms'] = 125
        result = plan(c, 'prepare', Path('/external/output'), 'a' * 40)
        workloads = [step['argv'] for step in result['prepare'] if '--prepare-policy-manifest' in step['argv']]
        self.assertEqual(len(workloads), 380)
        self.assertTrue(all(argv[argv.index('--pacing-max-lag-ms') + 1] == '125' for argv in workloads))

    def test_generate_builtin_gate_without_already_having_its_own_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = hpc_jobs.render(self.config(), "gate", tmp, "a" * 40)
            result = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_qos_is_explicit_and_invalid_values_rejected(self):
        script = hpc_jobs.render(self.config(), "gate", "/tmp/qos-hpc-job", "a" * 40)
        directives = dict(line.removeprefix("#SBATCH --").split("=", 1)
                          for line in script.splitlines() if line.startswith("#SBATCH --"))
        self.assertEqual(directives.get("qos"), "mig2-35")
        for value in (None, "", "bad\n#SBATCH --extra", "mig2-35 --extra", "bad/name"):
            with self.subTest(value=value):
                c = self.config()
                c["qos"] = value
                with self.assertRaisesRegex(ValueError, "qos"):
                    hpc_jobs.render(c, "gate", "/tmp/qos-hpc-job", "a" * 40)

    def test_stack_phases_warm_chaincode_before_measurements(self):
        from hpc_run import plan
        c = self.config()
        c.update(gate="/external/gate.json", policy_manifest="/external/catalog.json",
                 preflight="/external/preflight.json", pilot_report="/external/pilot.json",
                 pacing_max_lag_ms=1000)
        for phase in ("gate", "preflight", "e2-pilot", "e2", "e3", "e4"):
            with self.subTest(phase=phase):
                value = plan(c, phase, Path("/external/output"), "a" * 40)
                self.assertEqual(value["measure"][0]["argv"], ["python3", "scripts/e3_local_warmup.py",
                    "--out", "/external/output/fabric-warmup.json"])
                self.assertGreater(len(value["measure"]), 1)
        for phase in ("e1", "prepare"):
            value = plan(c, phase, Path("/external/output"), "a" * 40)
            self.assertFalse(value["stack"])
            self.assertFalse(any("scripts/e3_local_warmup.py" in step["argv"] for step in value["measure"]))

    def test_scheduler_budget_cannot_truncate_formal_workload_by_design(self):
        c = self.config()
        for phase in ('e2', 'e3', 'e4'):
            with self.assertRaisesRegex(ValueError, 'time budget'):
                hpc_jobs.render(c, phase, '/tmp/short-hpc-job', 'a'*40)
        c['time'] = '00:99:00'
        with self.assertRaises(ValueError):
            hpc_jobs.render(c, 'gate', '/tmp/short-hpc-job', 'a'*40)

    def test_missing_anvil_image_rejected_before_scheduling_gpu_setup(self):
        c = self.config()
        c['anvil_image'] = None
        with self.assertRaisesRegex(ValueError, 'anvil_image'):
            hpc_jobs.render(c, 'gate', '/tmp/missing-image-job', 'a'*40)

    def test_phase_plan_uses_formal_axes_and_separate_policy_preparation(self):
        from hpc_run import plan
        c = self.config()
        c.update(gate="/external/gate.json", policy_manifest="/external/catalog.json",
                 preflight="/external/preflight.json", pilot_report="/external/pilot.json",
                 pacing_max_lag_ms=1000)
        for phase in ("e2-pilot", "e2", "e3", "e4"):
            value = plan(c, phase, Path("/external/output"), "a" * 40)
            # Every proving pipeline exposes its real runner args without executing it.
            self.assertTrue(value["measure"])
        formal = plan(c, "e2", Path("/external/output"), "a" * 40)
        run = next(step["argv"] for step in formal["measure"] if step["argv"][0].endswith("e2_real_benchmark"))
        self.assertEqual(run[run.index("--seeds") + 1], "30")
        self.assertNotIn("--accelerated", run)
        self.assertTrue(formal["prepare"])
        e3 = next(step["argv"] for step in plan(c, "e3", Path("/external/output"), "a" * 40)["measure"]
                  if "scripts/e3_run.py" in step["argv"])
        self.assertEqual(e3[e3.index("--mode") + 1], "fabric-only")
        e4 = next(step["argv"] for step in plan(c, "e4", Path("/external/output"), "a" * 40)["measure"]
                  if "scripts/e4_run.py" in step["argv"])
        self.assertEqual(e4[e4.index("--plan-index") + 1], "0")
        self.assertEqual(e4[e4.index("--executor") + 1], "real-e3")

    def test_preparation_catalog_covers_both_campaigns_and_ab_workloads(self):
        from hpc_run import plan
        c = self.config()
        c["policy_manifest"] = "/external/gate-policy.json"
        value = plan(c, "prepare", Path("/external/output"), "a" * 40)
        prepares = [s["argv"] for s in value["prepare"] if "--prepare-policy-manifest" in s["argv"]]
        self.assertEqual(len(prepares), 380)  # E3 30 + E4 80 + 270.
        ab = [s["argv"] for s in value["prepare"] if "--prepare-only" in s["argv"]]
        self.assertEqual([a[a.index("--events-per-leaf") + 1] for a in ab], ["8", "64"])

    def test_invalid_selection_and_unreviewed_formal_input_rejected(self):
        from hpc_run import plan
        c = self.config()
        c["e3_seed"] = 30
        with self.assertRaises(ValueError):
            plan(c, "e3", Path("/external/output"), "a" * 40)
        with self.assertRaises(ValueError):
            hpc_jobs.render(self.config(), "e4", "/tmp/handoff", "a" * 40)

    def test_cpu_or_unreviewed_pilot_cannot_unlock_formal_cuda_e2(self):
        from hpc_run import PILOT_REASONS, validate_inputs
        with tempfile.TemporaryDirectory() as tmp:
            c = self.config()
            gate = Path(tmp) / 'gate.json'
            gate.write_text(json.dumps(dict(protocolVersion=2, gitCommit='a'*40, status='passed',
                verificationKind='sp1-groth16', anvilReceiptStatus=1, registry='0x'+'11'*20,
                tamperedChildRejected=True, tamperedAggregateProofRejected=True,
                tamperedAggregateValuesRejected=True)))
            pilot = Path(tmp) / 'pilot.json'
            record = dict(protocolVersion=2, run=dict(sourceRevision='a'*40, computeHost='gpu-node',
                prover='cpu', mode='poisson-paced', seeds=1, durationMin=1, lambdaEventsPerMin=480,
                sourceDirty=False, pacingMaxLagMs=1000, producerMode='event-concurrent-v2'),
                formalComplete=False, evidenceClass='nonformal-partial', nonformalReasons=list(PILOT_REASONS),
                aggregate=dict(anchoredLots=1))
            pilot.write_text(json.dumps(record))
            c.update(gate=str(gate), pilot_report=str(pilot), pilot_reviewed=True, pacing_max_lag_ms=1000)
            with self.assertRaises(ValueError):
                validate_inputs(c, 'e2', 'a'*40)
            record['run']['prover'] = 'cuda'
            pilot.write_text(json.dumps(record))
            validate_inputs(c, 'e2', 'a'*40)
            record['run']['mode'] = 'accelerated-pilot'
            pilot.write_text(json.dumps(record))
            with self.assertRaisesRegex(ValueError, 'paced'):
                validate_inputs(c, 'e2', 'a'*40)
            record['run']['mode'] = 'poisson-paced'
            pilot.write_text(json.dumps(record))
            c['pilot_reviewed'] = False
            with self.assertRaises(ValueError):
                validate_inputs(c, 'e2', 'a'*40)

    def test_paced_pilot_must_have_complete_verified_timing(self):
        from hpc_run import PILOT_REASONS, validate_inputs
        with tempfile.TemporaryDirectory() as tmp:
            c = self.config()
            gate = Path(tmp) / 'gate.json'
            gate.write_text(json.dumps(dict(protocolVersion=2, gitCommit='a'*40, status='passed',
                verificationKind='sp1-groth16', anvilReceiptStatus=1, registry='0x'+'11'*20,
                tamperedChildRejected=True, tamperedAggregateProofRejected=True,
                tamperedAggregateValuesRejected=True)))
            pilot = Path(tmp) / 'pilot.json'
            record = dict(protocolVersion=2, formalComplete=False, evidenceClass='nonformal-partial',
                nonformalReasons=list(PILOT_REASONS),
                run=dict(sourceRevision='a'*40, computeHost='gpu-node', prover='cuda', sourceDirty=False,
                         mode='poisson-paced', seeds=1, durationMin=1, lambdaEventsPerMin=480, pacingMaxLagMs=1000,
                         producerMode='event-concurrent-v2'),
                aggregate=dict(anchoredLots=1))
            c.update(gate=str(gate), pilot_report=str(pilot), pilot_reviewed=True, pacing_max_lag_ms=1000)
            pilot.write_text(json.dumps(record))
            validate_inputs(c, 'e2', 'a'*40)
            record['nonformalReasons'] += ['run summary reports incomplete workload',
                                           'seed 1: failed, saturated or incomplete lots']
            pilot.write_text(json.dumps(record))
            with self.assertRaises(ValueError):
                validate_inputs(c, 'e2', 'a'*40)
            record['saturationAccountingComplete'] = True
            pilot.write_text(json.dumps(record))
            validate_inputs(c, 'e2', 'a'*40)
            del record['nonformalReasons'][2:]
            record['nonformalReasons'].append('seed 1: actual offer pacing trace missing')
            pilot.write_text(json.dumps(record))
            with self.assertRaises(ValueError):
                validate_inputs(c, 'e2', 'a'*40)
            record['nonformalReasons'].pop()
            record['run']['pacingMaxLagMs'] = 2000
            pilot.write_text(json.dumps(record))
            with self.assertRaises(ValueError):
                validate_inputs(c, 'e2', 'a'*40)

    def test_generated_job_keeps_git_provenance_and_runs_in_fresh_workspace(self):
        # Real temporary Git source. External commands only stand in for unavailable HPC services.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "source"
            repo.mkdir()
            (repo / "payload").write_text("committed source")
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "add", "payload"], check=True)
            subprocess.run(["git", "-C", str(repo), "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                            "commit", "-qm", "fixture"], check=True)
            revision = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            c = self.config()
            c.update(account="verified", gres="gpu:1", prover="cpu", compute_host="gpu-node",
                     commands={"e1": [["python3", "-c",
                        "import pathlib,subprocess; pathlib.Path('../output/head').write_text(subprocess.check_output(['git','rev-parse','HEAD'],text=True)); assert pathlib.Path('payload').read_text()=='committed source'"]]})
            with patch.object(hpc_jobs, "REPO", repo):
                script = hpc_jobs.render(c, "e1", root / "runs", revision)
            fake = root / "bin"
            fake.mkdir()
            for name, content in {"hostname": "echo gpu-node", "docker": "exit 0", "flock": "exit 0"}.items():
                p = fake / name
                p.write_text("#!/bin/sh\n" + content + "\n")
                p.chmod(0o700)
            import os
            env = dict(os.environ, PATH=str(fake) + os.pathsep + os.environ['PATH'], SLURM_JOB_ID="123")
            result = subprocess.run(["bash"], input=script, env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / 'runs/123-e1/output/head').read_text().strip(), revision)
            second = subprocess.run(["bash"], input=script, env=env, text=True, capture_output=True)
            self.assertNotEqual(second.returncode, 0)  # No overwrite/retry into old evidence.


if __name__ == "__main__":
    unittest.main()
