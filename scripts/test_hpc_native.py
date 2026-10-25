"""Native E1 planning must preserve formal inputs without assuming Docker."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
import os
import sys
from unittest.mock import patch

from hpc_jobs import render
from hpc_run import plan, validate_inputs


class NativeHPCPlanning(unittest.TestCase):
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

    def test_native_inputs_fail_closed_for_unimplemented_campaigns_and_missing_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = self.config(Path(tmp))
            for phase in ("e2-pilot", "e2", "e3", "e4"):
                with self.subTest(phase=phase), self.assertRaisesRegex(ValueError, "native.*E1"):
                    validate_inputs(c, phase, "a" * 40)
            c["native_tools"] = "relative/tools"
            with self.assertRaisesRegex(ValueError, "native_tools"):
                validate_inputs(c, "gate", "a" * 40)


class NativeTopologyChecks(unittest.TestCase):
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
