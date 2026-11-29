"""Native planning must preserve formal inputs without assuming Docker."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
import os
import sys
from unittest.mock import patch
from contextlib import ExitStack

from hpc_jobs import render
from hpc_run import plan, validate_inputs
from policy_test_fixtures import native_evidence
import copy


class NativeHPCPlanning(unittest.TestCase):
    def test_e4_collects_gpu_readiness_inside_each_allocation_without_cpu_ab(self):
        c = self.config(Path('/external/tools'))
        c.update(gate='/external/gate.json', policy_manifest='/external/catalog.json', preflight='/external/old-ab.json',
                 e4_phase='screening', e4_plan_index=0)
        steps = plan(c, 'e4', Path('/external/output'), 'a' * 40)['measure']
        self.assertTrue(any('scripts/e2_preflight.py' in step['argv'] for step in steps))
        readiness = next(step['argv'] for step in steps if 'scripts/e2_preflight.py' in step['argv'])
        runner = next(step['argv'] for step in steps if 'scripts/e4_run.py' in step['argv'])
        self.assertEqual(readiness[readiness.index('--source-revision') + 1], 'a' * 40)
        self.assertEqual(runner[runner.index('--runtime-preflight') + 1], '/external/output/e4-preflight.json')
        self.assertNotIn('--preflight-ab', runner)

    def config(self, tools):
        return dict(partition="normal", account="uit", qos="mig2-35", gres="gpu:2g.35gb:1",
                    time="02:00:00", container_runtime="native", compute_host="h200node01",
                    cpus=4, memory_gib=64, prover="cuda", concurrency=1,
                    native_tools=str(tools), epoch_base=700001, wall_time_s=7200,
                    prepare_scope="e1")

    def test_native_gate_generates_without_docker_or_anvil_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = self.config(Path(tmp))
            script = render(c, "gate", Path(tmp) / "runs", "a" * 40)
            result = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            # The generated executable plan must target the native services, not unused defaults.
            value = plan(c, "gate", Path(tmp) / "output", "a" * 40)
            proof = next(s["argv"] for s in value["measure"] if s["argv"][0].endswith("e3_epoch_gate"))
            self.assertEqual(proof[proof.index("--fabric-gateway") + 1], "http://127.0.0.1:18080")
            warmup = value["measure"][0]["argv"]
            self.assertEqual(warmup[warmup.index("--fabric-gateway") + 1], "http://127.0.0.1:18080")

    def test_build_cache_target_is_also_used_for_proof_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / 'config.json'
            config.write_text(json.dumps(self.config(root)))
            repo = Path(__file__).resolve().parents[1]
            result = subprocess.run([sys.executable, 'scripts/hpc_run.py', '--config', str(config), '--phase', 'gate'],
                                    cwd=repo, env=dict(os.environ, CARGO_TARGET_DIR='/outside/sp1-cache'),
                                    text=True, capture_output=True, check=True)
            value = json.loads(result.stdout)
            self.assertEqual(value['prepare'][0]['argv'][0], '/outside/sp1-cache/release/e3_epoch_gate')
            proof = next(s['argv'] for s in value['measure'] if s['argv'][0].endswith('e3_epoch_gate'))
            self.assertEqual(proof[0], '/outside/sp1-cache/release/e3_epoch_gate')

    def test_e1_preparation_creates_only_ab_snapshots(self):
        c = self.config(Path("/external/tools"))
        c["policy_manifest"] = "/external/gate-policy.json"
        value = plan(c, "prepare", Path("/external/output"), "a" * 40)
        self.assertEqual(len(value["prepare"]), 3)
        snapshots = [s["argv"] for s in value["prepare"] if "--prepare-only" in s["argv"]]
        self.assertEqual([s[s.index("--events-per-leaf") + 1] for s in snapshots], ["8", "64"])
        self.assertEqual(value["policy_manifest"], "/external/output/catalog.json")

    def test_native_preflight_still_uses_existing_twenty_sample_runner(self):
        c = self.config(Path("/external/tools"))
        c["policy_manifest"] = "/external/catalog.json"
        value = plan(c, "preflight", Path("/external/output"), "a" * 40)
        command = value["measure"][1]["argv"]
        self.assertEqual(command[:2], ["python3", "scripts/e4_preflight.py"])
        self.assertEqual(command[command.index("--anvil-rpc") + 1], "http://127.0.0.1:18545")

    def test_native_inputs_still_require_tools_and_matching_gate_for_e2(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = self.config(Path(tmp))
            for phase in ("e2-pilot", "e2-paced-pilot", "e2"):
                with self.subTest(phase=phase), self.assertRaisesRegex(ValueError, 'requires an existing absolute gate'):
                    validate_inputs(c, phase, "a" * 40)
            c["native_tools"] = "relative/tools"
            with self.assertRaisesRegex(ValueError, "native_tools"):
                validate_inputs(c, "gate", "a" * 40)

    def test_native_e3_e4_reach_matching_gate_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = self.config(Path(tmp))
            for phase in ('e3', 'e4'):
                with self.subTest(phase=phase), self.assertRaisesRegex(ValueError, 'requires an existing absolute gate'):
                    validate_inputs(c, phase, 'a' * 40)

    def test_native_e3_e4_plans_use_the_owned_gateway_and_anchor(self):
        c = self.config(Path('/external/tools'))
        c.update(gate='/external/gate.json', policy_manifest='/external/catalog.json',
                 preflight='/external/preflight.json', e3_seed=0, e3_mode='proposed',
                 e4_phase='screening', e4_plan_index=0)
        for phase in ('e3', 'e4'):
            value = plan(c, phase, Path('/external/output'), 'a' * 40)
            run = value['measure'][-1]['argv']
            with self.subTest(phase=phase):
                self.assertEqual(run[run.index('--fabric-gateway') + 1], 'http://127.0.0.1:18080')
                self.assertEqual(run[run.index('--anchor-server') + 1], 'http://127.0.0.1:18546')
        run = plan(c, 'e3', Path('/external/output'), 'a' * 40)['measure'][-1]['argv']
        self.assertEqual(run[run.index('--anvil-rpc') + 1], 'http://127.0.0.1:18545')

    def test_native_e2_plan_binds_preflight_and_binary_to_the_owned_services(self):
        c = self.config(Path('/external/tools'))
        c['pacing_max_lag_ms'] = 1000
        for phase in ('e2-pilot', 'e2'):
            value = plan(c, phase, Path('/external/output'), 'b' * 40)
            preflight, run = value['measure'][1]['argv'], value['measure'][2]['argv']
            for command in (preflight, run):
                self.assertEqual(command[command.index('--fabric-gateway') + 1], 'http://127.0.0.1:18080')
                self.assertEqual(command[command.index('--anchor-server') + 1], 'http://127.0.0.1:18546')
            self.assertEqual(preflight[preflight.index('--anvil-rpc') + 1], 'http://127.0.0.1:18545')
            self.assertEqual(run[run.index('--duration-min') + 1], '1' if phase == 'e2-pilot' else '60')
            self.assertEqual(run[run.index('--seeds') + 1], '1' if phase == 'e2-pilot' else '30')
            self.assertEqual('--accelerated' in run, phase == 'e2-pilot')

    def test_formal_e2_requires_a_predeclared_pacing_limit(self):
        c = self.config(Path('/external/tools'))
        with self.assertRaisesRegex(ValueError, 'pacing'):
            plan(c, 'e2', Path('/external/output'), 'b' * 40)
        c['pacing_max_lag_ms'] = 1000
        value = plan(c, 'e2', Path('/external/output'), 'b' * 40)
        for command in (value['prepare'][0]['argv'], value['measure'][2]['argv']):
            self.assertEqual(command[command.index('--pacing-max-lag-ms') + 1], '1000')

    def test_paced_pilot_is_short_nonformal_and_requires_a_lag_limit(self):
        c = self.config(Path('/external/tools'))
        with self.assertRaisesRegex(ValueError, 'pacing'):
            plan(c, 'e2-paced-pilot', Path('/external/output'), 'b' * 40)
        c['pacing_max_lag_ms'] = 125
        value = plan(c, 'e2-paced-pilot', Path('/external/output'), 'b' * 40)
        prepare = value['prepare'][0]['argv']
        run, analyze = value['measure'][2]['argv'], value['measure'][3]['argv']
        for command in (prepare, run):
            self.assertEqual(command[command.index('--pacing-max-lag-ms') + 1], '125')
        self.assertEqual(run[run.index('--duration-min') + 1], '1')
        self.assertEqual(run[run.index('--seeds') + 1], '1')
        self.assertNotIn('--accelerated', run)
        self.assertIn('--allow-partial', analyze)

    def test_native_campaign_scripts_keep_gate_catalog_and_pilot_checks(self):
        import hashlib
        from test_e4 import preflight_fixture
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            c = self.config(root)
            gate = dict(protocolVersion=2, gitCommit='b' * 40, status='passed',
                verificationKind='sp1-groth16', anvilReceiptStatus=1, registry='0x' + '11' * 20,
                tamperedChildRejected=True, tamperedAggregateProofRejected=True, tamperedAggregateValuesRejected=True,
                policyProgramVKeyDigest='leaf', aggregateProgramVKeyDigest='aggregate', aggregateProgramVKey='program')
            policy = dict(protocolVersion=2, sourceRevision='b' * 40, leafVKeyDigest='leaf', aggregateVKeyDigest='aggregate', aggregateProgramVKey='program')
            preflight = preflight_fixture()
            preflight.update(gitCommit='b' * 40, computeHost='h200node01',
                registry_manifest_sha256=hashlib.sha256(json.dumps(policy).encode()).hexdigest())
            pilot = dict(protocolVersion=2, run=dict(sourceRevision='b' * 40, computeHost='h200node01',
                prover='cuda', sourceDirty=False, mode='poisson-paced', durationMin=1, seeds=1, lambdaEventsPerMin=480,
                pacingMaxLagMs=1000, producerMode='bounded-concurrent-v1'),
                formalComplete=False, evidenceClass='nonformal-partial',
                nonformalReasons=['concurrent producer is not yet validated for formal E2',
                                  'formal workload requires 480 events/min, 60 minutes and exactly 30 seeds'],
                aggregate=dict(anchoredLots=1))
            for name, record in (('gate', gate), ('policy_manifest', policy), ('preflight', preflight), ('pilot_report', pilot)):
                path = root / (name + '.json')
                path.write_text(json.dumps(record))
                c[name] = str(path)
            c.update(time='40:00:00', pilot_reviewed=True, e3_seed=0, e3_mode='proposed',
                     e4_phase='screening', e4_plan_index=0, pacing_max_lag_ms=1000)
            for phase in ('e2-pilot', 'e2-paced-pilot', 'e2', 'e3', 'e4'):
                with self.subTest(phase=phase):
                    script = render(c, phase, root / 'runs', 'b' * 40)
                    checked = subprocess.run(['bash', '-n'], input=script, text=True, capture_output=True)
                    self.assertEqual(checked.returncode, 0, checked.stderr)
            policy['sourceRevision'] = 'c' * 40
            Path(c['policy_manifest']).write_text(json.dumps(policy))
            with self.assertRaisesRegex(ValueError, 'catalog source revision'):
                validate_inputs(c, 'e3', 'b' * 40)
            policy['sourceRevision'] = 'b' * 40
            Path(c['policy_manifest']).write_text(json.dumps(policy))
            gate['tamperedChildRejected'] = False
            Path(c['gate']).write_text(json.dumps(gate))
            for phase in ('e2-pilot', 'e2-paced-pilot', 'e2', 'e3', 'e4'):
                with self.subTest(phase=phase), self.assertRaisesRegex(ValueError, 'tamper gate'):
                    render(c, phase, root / 'runs', 'b' * 40)



class NativeCampaignEvidence(unittest.TestCase):
    def test_e4_accepts_allocation_gpu_readiness_without_ab_samples(self):
        import csv
        import e4_plan
        import e4_run
        from test_e2_real_analyze import complete_fixture
        from test_e4 import PAIR
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as patches:
            root = Path(tmp)
            row = next(e4_plan.generate_rows(e4_plan.PHASES))
            with (root / 'plan.csv').open('w') as stream:
                writer = csv.DictWriter(stream, fieldnames=list(row)); writer.writeheader(); writer.writerow(row)
            (root / 'policy.json').write_text(json.dumps(dict(protocolVersion=2, acceptedPolicies=[PAIR], workloads=[dict(
                **{k: row[k] for k in ('seed', 'np', 'shipment', 'epoch_s')}, epochs=4)])))
            (root / 'gate.json').write_text(json.dumps(dict(protocolVersion=2, verificationKind='sp1-groth16',
                registry='0x'+'11'*20, status='passed', anvilReceiptStatus=1, transactionHash='0x1', gitCommit='b'*40)))
            preflight = complete_fixture(seeds=1, lots_per_seed=1)[0][0]['preflight']
            preflight['topology'] = native_evidence()
            (root / 'preflight.json').write_text(json.dumps(preflight))
            (root / 'binary').touch()
            argv = ['e4_run', '--plan', str(root/'plan.csv'), '--phase', 'screening', '--executor', 'real-e3',
                '--out', str(root/'raw.jsonl'), '--manifest-out', str(root/'manifest.json'), '--wall-time-s', '7200',
                '--prover', 'cuda', '--real-binary', str(root/'binary'), '--e3-gate-manifest', str(root/'gate.json'),
                '--runtime-preflight', str(root/'preflight.json'), '--policy-manifest', str(root/'policy.json'),
                '--git-commit', 'b'*40, '--fabric-gateway', 'http://127.0.0.1:18080',
                '--anchor-server', 'http://127.0.0.1:18546', '--anvil-rpc', 'http://127.0.0.1:18545']
            patches.enter_context(patch.object(sys, 'argv', argv))
            patches.enter_context(patch.object(e4_run.socket, 'gethostname', return_value='fixture'))
            patches.enter_context(patch.object(e4_run, 'verify_topology', return_value=native_evidence()))
            patches.enter_context(patch.object(e4_run.RealE3Executor, 'run', return_value=dict(status='censored')))
            patches.enter_context(patch.dict(os.environ, {'CUDA_VISIBLE_DEVICES': 'MIG-fixture', 'SLURM_JOB_ID': '123'}))
            e4_run.main()
            result = json.loads((root/'raw.jsonl').read_text())
            manifest = json.loads((root/'manifest.json').read_text())
            self.assertEqual(result['runtimePreflight']['topology']['jobId'], '123')
            self.assertEqual(result['runtimePreflight']['sourceRevision'], 'b'*40)
            self.assertEqual(result['gpuAllocation'], {'cudaVisibleDevices': 'MIG-fixture', 'slurmJobId': '123'})
            self.assertEqual(manifest['software']['sp1_version'], '6.3.1')
            self.assertEqual(manifest['software']['anvil_version'], preflight['topology']['anvilClientVersion'])
            argv[argv.index('--out') + 1] = str(root/'missing-gpu-raw.jsonl')
            argv[argv.index('--manifest-out') + 1] = str(root/'missing-gpu-manifest.json')
            with patch.dict(os.environ, {'CUDA_VISIBLE_DEVICES': '  '}), self.assertRaises(SystemExit):
                e4_run.main()
            self.assertFalse((root/'missing-gpu-raw.jsonl').exists())

    def test_e4_records_current_allocation_instead_of_preflight_process_ids(self):
        import csv
        import hashlib
        import e4_plan
        import e4_run
        from test_e4 import preflight_fixture, PAIR
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as patches:
            root = Path(tmp)
            row = next(e4_plan.generate_rows(e4_plan.PHASES))
            with (root / 'plan.csv').open('w') as stream:
                writer = csv.DictWriter(stream, fieldnames=list(row))
                writer.writeheader()
                writer.writerow(row)
            policy = dict(protocolVersion=2, acceptedPolicies=[PAIR], workloads=[dict(
                **{k: row[k] for k in ('seed', 'np', 'shipment', 'epoch_s')}, epochs=4)])
            (root / 'policy.json').write_text(json.dumps(policy))
            gate = dict(protocolVersion=2, verificationKind='sp1-groth16', registry='0x' + '11' * 20,
                        status='passed', anvilReceiptStatus=1, transactionHash='0x1', gitCommit='b' * 40)
            (root / 'gate.json').write_text(json.dumps(gate))
            preflight = preflight_fixture()
            preflight.update(gitCommit='b' * 40, computeHost='fixture', topologyEvidence=native_evidence(),
                registry_manifest_sha256=hashlib.sha256((root / 'policy.json').read_bytes()).hexdigest())
            for key in ('leaf8_cpu_ms', 'leaf8_gpu_ms', 'leaf64_cpu_ms', 'leaf64_gpu_ms', 'aggregate2_cpu_ms', 'aggregate2_gpu_ms'):
                preflight[key] = 1
            (root / 'preflight.json').write_text(json.dumps(preflight))
            (root / 'binary').touch()
            current = native_evidence()
            current['jobId'] = '124'
            for process in current['fabricProcesses'].values():
                process['pid'] += 1000
            argv = ['e4_run', '--plan', str(root / 'plan.csv'), '--phase', 'screening', '--executor', 'real-e3',
                    '--out', str(root / 'raw.jsonl'), '--manifest-out', str(root / 'manifest.json'),
                    '--wall-time-s', '7200', '--prover', 'cuda', '--real-binary', str(root / 'binary'),
                    '--e3-gate-manifest', str(root / 'gate.json'), '--preflight-ab', str(root / 'preflight.json'),
                    '--policy-manifest', str(root / 'policy.json'), '--git-commit', 'b' * 40,
                    '--fabric-gateway', 'http://127.0.0.1:18080', '--anchor-server', 'http://127.0.0.1:18546',
                    '--anvil-rpc', 'http://127.0.0.1:18545']
            patches.enter_context(patch.object(sys, 'argv', argv))
            patches.enter_context(patch.object(e4_run.socket, 'gethostname', return_value='fixture'))
            patches.enter_context(patch.object(e4_run, 'verify_topology', return_value=current, create=True))
            patches.enter_context(patch.object(e4_run.RealE3Executor, 'run', return_value=dict(status='censored')))
            patches.enter_context(patch.dict(os.environ))
            e4_run.main()
            result = json.loads((root / 'manifest.json').read_text())
            self.assertEqual(result['topologyEvidence']['jobId'], '124')
            raw = json.loads((root / 'raw.jsonl').read_text())
            self.assertEqual(raw['topologyEvidence']['fabricProcesses']['peer1']['pid'], 1103)
            self.assertEqual(result['software']['fabric_preflight_processes']['peer1']['pid'], 103)
            self.assertEqual(result['e3_manifest_ref'], str(root / 'gate.json'))
            self.assertEqual(result['preflight_ab']['topologyEvidence']['jobId'], '123')

    def test_e2_analyzer_accepts_native_provenance_without_claiming_formal_completion(self):
        import hashlib
        from test_e2_real_analyze import complete_fixture
        from e2_real_analyze import analyze_records
        rows, manifest, raw = complete_fixture(seeds=1, lots_per_seed=1)
        preflight = rows[0]['preflight']
        preflight['topology'] = native_evidence()
        rows[0]['preflightRecordSHA256'] = hashlib.sha256(json.dumps(preflight, separators=(',', ':'), sort_keys=True).encode()).hexdigest()
        result = analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw,
                                 expected_seeds=1, allow_partial=True)
        self.assertFalse(result['formalComplete'])
        preflight['topology']['fabricProcesses'].pop('peer2')
        rows[0]['preflightRecordSHA256'] = hashlib.sha256(json.dumps(preflight, separators=(',', ':'), sort_keys=True).encode()).hexdigest()
        with self.assertRaises(ValueError):
            analyze_records(rows, policy_manifest=manifest, policy_manifest_bytes=raw,
                            expected_seeds=1, allow_partial=True)

    def test_native_snapshot_validation_retains_process_and_endorsement_guards(self):
        from e4_preflight import validate_topology_record
        value = native_evidence()
        validate_topology_record(value, 'b' * 40, 'fixture')
        mutations = [lambda v: v['fabricProcesses'].pop('orderer3'),
                     lambda v: v['fabricProcesses']['peer1'].update(executableSHA256=''),
                     lambda v: v['fabricProcesses']['peer1'].update(uid=2000),
                     lambda v: v['fabricProcesses']['peer1'].update(pid=100),
                     lambda v: v.update(sourceRevision='a' * 40),
                     lambda v: v.update(computeHost='another-host'),
                     lambda v: v['committedDefinitions'][0]['approvals'].update(Org2MSP=False),
                     lambda v: v['ledgerInfo'][1].update(height=6),
                     lambda v: v.update(runtime='unknown')]
        for mutation in mutations:
            broken = copy.deepcopy(value)
            mutation(broken)
            with self.subTest(value=broken), self.assertRaises(ValueError):
                validate_topology_record(broken, 'b' * 40, 'fixture')
        value['sourceRevision'] = None
        with self.assertRaises(ValueError):
            validate_topology_record(value, None, 'fixture')

    def test_native_e3_partial_evidence_is_readable_without_fabric_images(self):
        from e3_analyze import analyze
        from e4_preflight import mode_order
        topology = native_evidence()
        value = dict(protocolVersion=2, registry_manifest_sha256='a' * 64,
            acceptedPolicies=[dict(certificateRoot='0x' + '11' * 32, polygonCommitment='0x' + '22' * 32)],
            hardware=dict(hostname='fixture', cpu_model='fixture', cpu_logical=4, ram_bytes=64000,
                          gpu_model_driver='fixture', cuda_toolkit='fixture', os='fixture'),
            software=dict(sp1_version='fixture', fabric_processes=topology['fabricProcesses'], anvil_version='anvil/v1.8.6'),
            topologyEvidence=topology,
            ledgerIsolation=dict(protocolVersion=2, sourceRevision='b' * 40, computeHost='fixture',
                freshLedger=True, seed=0, mode='fabric-only', order=0, namespace='e3-0-fabric-only', runtimePath='/private/123'),
            mode_order=mode_order(0), mode_order_index=0, mode='fabric-only', seed=0, np=125,
            lambda_events_per_min=480, duration_min=60, shipment=64, epochs_target=60,
            git_commit='b' * 40, gate_transaction_hash='0x1', prover='cuda',
            measurement=dict(status='censored', offered_events=10))
        self.assertFalse(analyze([value], allow_partial=True)['formal'])
        value['topologyEvidence']['fabricProcesses'].pop('peer2')
        with self.assertRaises(ValueError):
            analyze([value], allow_partial=True)


class NativeTopologyChecks(unittest.TestCase):
    def test_anchor_startup_uses_trusted_manifest_and_cleans_up_on_caller_error(self):
        import native_topology as native
        from native_stack import Diagnostic

        class PreparedStack(Diagnostic):
            def execute(self, source_snapshot):
                (self.runtime / 'channel.block').write_bytes(b'channel')
                return {'source': source_snapshot}

            def start(self, name, argv, env):
                # Replace only the unavailable Node/EVM service with a sleeping child.
                self.anchor_argv, self.anchor_env = argv, env
                super().start(name, [sys.executable, '-c', 'import time; time.sleep(30)'], {})

        with tempfile.TemporaryDirectory() as tmp, ExitStack() as patches:
            root = Path(tmp)
            (root / 'tools').mkdir()
            (root / 'tools/ready.json').write_text('{}')
            (root / 'output').mkdir()
            repo = Path(__file__).resolve().parents[1]
            created = []
            def stack_factory(*args):
                stack = PreparedStack(*args)
                created.append(stack)
                return stack
            patches.enter_context(patch.object(native, 'require_allocation'))
            patches.enter_context(patch('native_tools.install'))
            patches.enter_context(patch.object(native, 'check_ports'))
            patches.enter_context(patch.object(native, 'Diagnostic', side_effect=stack_factory))
            patches.enter_context(patch.object(native, 'verify_native_topology', return_value=native_evidence()))
            patches.enter_context(patch.object(native, 'process_identity', side_effect=lambda pid: dict(pid=pid)))
            patches.enter_context(patch.object(native, 'http_json', return_value=dict(status='ok', protocolVersion=2,
                verificationKind='sp1-groth16', registry='0x' + '11' * 20)))
            patches.enter_context(patch.dict(os.environ, SLURM_JOB_ID='123'))
            manifest = root / 'policy.json'
            manifest.write_text('{}')
            with self.assertRaisesRegex(RuntimeError, 'caller failure'):
                with native.running_stack(repo, root, root / 'tools', 'b' * 40, policy_manifest=manifest) as env:
                    self.assertEqual(env['EUDR_ANCHOR_SERVER'], 'http://127.0.0.1:18546')
                    self.assertEqual(created[0].anchor_env['POLICY_MANIFEST'], str(manifest.resolve()))
                    self.assertEqual(created[0].anchor_env['ANVIL_RPC'], 'http://127.0.0.1:18545')
                    self.assertEqual(created[0].anchor_env['E2_ANCHOR_LISTEN'], '127.0.0.1:18546')
                    self.assertEqual(created[0].anchor_argv, ['node', repo / 'contracts/test/anvil_sp1_anchor_server.mjs'])
                    self.assertTrue((root / 'output/native-anchor.json').is_file())
                    raise RuntimeError('caller failure')
            self.assertIsNotNone(created[0].children[0][1].poll())

    def test_raft_membership_and_two_orgs_are_required(self):
        from native_topology import validate_channel
        orderer = {"values": {"ConsensusType": {"value": {"type": "etcdraft", "metadata": {
            "consenters": [{"host": "127.0.0.1", "port": p} for p in (17050, 18050, 19050)]}}}}}
        block = {"data": {"data": [{"payload": {"data": {"config": {"channel_group": {"groups": {
            "Orderer": orderer, "Application": {"groups": {"Org1MSP": {}, "Org2MSP": {}}}}}}}}}]}}
        validate_channel(block)
        orderer["values"]["ConsensusType"]["value"]["metadata"]["consenters"].pop()
        with self.assertRaisesRegex(ValueError, "Raft"):
            validate_channel(block)

    def test_reused_pid_or_changed_executable_is_rejected(self):
        from native_topology import process_identity, check_process
        import native_topology
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / "orderer"
            binary.write_bytes(b"test binary")
            proc = root / "proc" / "123"
            proc.mkdir(parents=True)
            (proc / "exe").symlink_to(binary)
            # /proc stat fields 3..22: state, 18 intervening fields, then start ticks.
            (proc / "stat").write_text("123 (orderer) S " + "0 " * 18 + "42\n")
            with patch.object(native_topology, "PROC", root / "proc"):
                identity = process_identity(123)
                check_process(identity, binary)
                (proc / "stat").write_text("123 (orderer) S " + "0 " * 18 + "43\n")
                with self.assertRaisesRegex(RuntimeError, "identity"):
                    check_process(identity, binary)
                (proc / "stat").write_text("123 (orderer) S " + "0 " * 18 + "42\n")
                binary.write_bytes(b"different binary")
                with self.assertRaisesRegex(RuntimeError, "identity"):
                    check_process(identity, binary)

    def test_stopped_process_is_rejected(self):
        from native_topology import check_process
        with self.assertRaises((OSError, RuntimeError)):
            check_process(dict(pid=2147483647, startTicks=42), Path("/missing/orderer"))

    def test_native_selection_never_falls_back_to_container_claims(self):
        import e4_preflight
        with patch.dict("os.environ", {"EUDR_TOPOLOGY_RUNTIME": "native", "EUDR_NATIVE_TOPOLOGY": "/missing/state.json"}):
            with self.assertRaises((OSError, RuntimeError)):
                e4_preflight.verify_topology("http://127.0.0.1:18080", "http://127.0.0.1:18545")


if __name__ == "__main__":
    unittest.main()
