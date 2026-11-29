import hashlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import native_stack


class NativeStackTests(unittest.TestCase):
    def test_smoke_event_id_never_collides_with_measured_or_warmup_events(self):
        # E3 cells use seed * 200_000 + n (seed 0 starts at event 0); E4 seeds are large but < 2**32.
        import e3_local_warmup
        smoke = native_stack.SMOKE_EVENT_ID
        self.assertNotEqual(smoke, e3_local_warmup.EVENT_ID)
        self.assertLess(smoke, 2**63)
        self.assertGreater(smoke, (2**32) * 200_000 + 10**7)
        self.assertNotIn('"9"', Path(native_stack.__file__).read_text())

    def test_config_keeps_three_distinct_raft_endpoints(self):
        root = Path(__file__).resolve().parents[1]
        text = native_stack.configtx(root / "infra/fabric/raft/configtx.yaml", Path("/private/run"))
        for port in (17050, 18050, 19050):
            self.assertIn(f"127.0.0.1:{port}", text)
            self.assertIn(f"Host: 127.0.0.1\n            Port: {port}", text)
        self.assertIn("/private/run/organizations/", text)
        self.assertIn("BatchTimeout: 2s", text)
        self.assertNotIn("orderer2.example.com:7050", text)

    def test_tls_package_contains_connection_not_private_key(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "chaincode.tgz"
            package_id = native_stack.package_chaincode(path, 17052, "PUBLIC ROOT")
            self.assertEqual(package_id, "e2epcis_native:" + hashlib.sha256(path.read_bytes()).hexdigest())
            with tarfile.open(path) as outer:
                self.assertEqual(set(outer.getnames()), {"metadata.json", "code.tar.gz"})
                self.assertEqual(json.load(outer.extractfile("metadata.json"))["type"], "ccaas")
                with tarfile.open(fileobj=io.BytesIO(outer.extractfile("code.tar.gz").read())) as code:
                    self.assertEqual(code.getnames(), ["connection.json"])
                    connection = json.load(code.extractfile("connection.json"))
            self.assertEqual(connection["address"], "127.0.0.1:17052")
            self.assertTrue(connection["tls_required"])
            self.assertEqual(connection["root_cert"], "PUBLIC ROOT")

    def test_generated_certificates_cover_loopback_ip(self):
        root = Path(__file__).resolve().parents[1]
        text = native_stack.crypto_config(root / "infra/fabric/raft/crypto-config.yaml")
        self.assertEqual(text.count("SANS: [localhost, 127.0.0.1]"), 5)

    def test_allocation_and_busy_port_fail_closed(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "Slurm"):
                native_stack.require_allocation()
        with socket.socket() as held:
            held.bind(("127.0.0.1", 0))
            with self.assertRaises(OSError):
                native_stack.check_ports([held.getsockname()[1]])

    def test_existing_runtime_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "runtime"
            native_stack.create_runtime(path)
            sentinel = path / "keep"
            sentinel.write_text("evidence")
            with self.assertRaises(FileExistsError):
                native_stack.create_runtime(path)
            self.assertEqual(sentinel.read_text(), "evidence")

    def test_external_builder_releases_the_tls_connection(self):
        builder = Path(__file__).resolve().parents[1] / "infra/fabric/native/ccaas_builder/bin"
        with tempfile.TemporaryDirectory() as temp:
            source, meta, build, release = [Path(temp) / name for name in ("source", "meta", "build", "release")]
            for path in (source, meta, build, release):
                path.mkdir()
            (meta / "metadata.json").write_text('{"type":"golang"}')
            self.assertEqual(subprocess.run([builder / "detect", source, meta]).returncode, 1)
            (meta / "metadata.json").write_text('{"type":"ccaas"}')
            subprocess.run([builder / "detect", source, meta], check=True)
            (source / "connection.json").write_text('{"tls_required":true}')
            subprocess.run([builder / "build", source, meta, build], check=True)
            subprocess.run([builder / "release", build, release], check=True)
            self.assertEqual((release / "chaincode/server/connection.json").read_text(), '{"tls_required":true}')

    def test_waits_for_pending_anvil_receipt(self):
        answers = iter([None, {"status": "0x1", "transactionHash": "0xtest"}])
        calls = []

        def rpc(method, params):
            calls.append((method, params))
            return next(answers)

        with patch("native_stack.time.sleep"):
            result = native_stack.wait_receipt(rpc, "0xtest")
        self.assertEqual(result["status"], "0x1")
        self.assertEqual(calls, [("eth_getTransactionReceipt", ["0xtest"])] * 2)

    def test_pending_receipt_has_a_deadline(self):
        with patch("native_stack.time.sleep"):
            with self.assertRaisesRegex(RuntimeError, "receipt deadline"):
                native_stack.wait_receipt(lambda *_: None, "0xtest")


if __name__ == "__main__":
    unittest.main()
