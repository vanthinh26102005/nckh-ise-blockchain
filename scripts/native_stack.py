#!/usr/bin/env python3
"""Allocation-only native topology diagnostic; never produces formal gate evidence."""
import argparse
import base64
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tarfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen


ORDERER_PORTS = (17050, 18050, 19050)
ADMIN_PORTS = (17053, 18053, 19053)
PEER_PORTS = (17051, 19051)
CC_PORTS = (17052, 19052)
CHANNEL = "e2channel"
POLICY = "AND('Org1MSP.peer','Org2MSP.peer')"
# Reserved smoke-commit id, disjoint from every workload id (E3 seed 0 starts at event 0) and from the
# E3 chaincode warmup id 2**63 - 1, so the startup check never pre-occupies a measured event.
SMOKE_EVENT_ID = 2**63 - 2


def require_allocation():
    if not os.environ.get("SLURM_JOB_ID") or socket.gethostname().startswith("login"):
        raise RuntimeError("native topology must run inside a Slurm compute allocation")


def create_runtime(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=False)


def check_ports(ports):
    sockets = []
    try:
        for port in ports:
            sock = socket.socket()
            sockets.append(sock)
            sock.bind(("127.0.0.1", port))
    finally:
        for sock in sockets:
            sock.close()


def configtx(template, runtime):
    text = template.read_text().replace("runtime/organizations/", str(runtime / "organizations") + "/")
    for n, port in enumerate(ORDERER_PORTS, 1):
        text = text.replace(f"orderer{n}.example.com:7050", f"127.0.0.1:{port}")
        old = f"Host: orderer{n}.example.com\n            Port: 7050"
        if text.count(old) != 1:
            raise ValueError("unexpected source Raft configuration")
        text = text.replace(old, f"Host: 127.0.0.1\n            Port: {port}")
    # Anchor peers make cross-org discovery independent of Docker DNS.
    for n, port in zip((1, 2), PEER_PORTS):
        old = f"    ID: Org{n}MSP\n"
        if text.count(old) != 1:
            raise ValueError("unexpected source organization configuration")
        text = text.replace(old, old + f"    AnchorPeers:\n      - Host: 127.0.0.1\n        Port: {port}\n")
    return text


def crypto_config(template):
    text = template.read_text()
    if text.count("SANS: [localhost]") != 5:
        raise ValueError("unexpected source TLS SAN configuration")
    return text.replace("SANS: [localhost]", "SANS: [localhost, 127.0.0.1]")


def archive_bytes(files):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            entry.mode = 0o600
            archive.addfile(entry, io.BytesIO(data))
    return stream.getvalue()


def package_chaincode(path, port, root_cert):
    connection = dict(address=f"127.0.0.1:{port}", dial_timeout="10s",
                      tls_required=True, client_auth_required=False, root_cert=root_cert)
    code = archive_bytes({"connection.json": json.dumps(connection).encode()})
    meta = dict(path="", type="ccaas", label="e2epcis_native")
    data = archive_bytes({"metadata.json": json.dumps(meta).encode(), "code.tar.gz": code})
    path.write_bytes(data)
    return "e2epcis_native:" + hashlib.sha256(data).hexdigest()


def http_json(url, data=None):
    request = Request(url, data=None if data is None else json.dumps(data).encode(),
                      headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=90) as response:
        return json.load(response)


def wait_receipt(rpc, tx_hash):
    # eth_sendTransaction acknowledges submission before Anvil finishes mining.
    for _ in range(100):
        receipt = rpc("eth_getTransactionReceipt", [tx_hash])
        if receipt is not None:
            return receipt
        time.sleep(0.1)
    raise RuntimeError("Anvil receipt deadline exceeded")


class Diagnostic:
    def __init__(self, repo, runtime, tools):
        self.repo, self.runtime, self.tools = repo, runtime, tools
        self.logs = runtime / "logs"
        self.logs.mkdir()
        self.children = []
        self.env = os.environ.copy()
        self.env["PATH"] = str(tools / "fabric/bin") + ":" + str(tools / "foundry") + ":" + self.env["PATH"]
        self.env["FABRIC_CFG_PATH"] = str(tools / "fabric/config")
        self.env["FABRIC_LOGGING_SPEC"] = "INFO"
        self.env["GOMAXPROCS"] = "2"
        self.stage = "initializing"
        self.sequence = 0

    def run(self, args, env=None, cwd=None):
        self.sequence += 1
        log = self.logs / f"command-{self.sequence:03d}.log"
        print(f"NATIVE_STAGE {self.stage}: {' '.join(map(str, args))}", flush=True)
        with log.open("w") as stream:
            result = subprocess.run(list(map(str, args)), env=self.env | (env or {}), cwd=cwd,
                                    stdout=subprocess.PIPE, stderr=stream, text=True, timeout=600)
            stream.write(result.stdout)
        if result.returncode:
            raise RuntimeError(f"command failed ({result.returncode}); see {log.name}")
        return result.stdout

    def start(self, name, args, env):
        log = (self.logs / f"{name}.log").open("w")
        process = subprocess.Popen(list(map(str, args)), env=self.env | env, stdout=log, stderr=log,
                                   start_new_session=True)
        self.children.append((name, process, log))

    def alive(self):
        for name, process, _ in self.children:
            if process.poll() is not None:
                raise RuntimeError(f"{name} exited early ({process.returncode}); inspect its log")

    def retry(self, function):
        last = None
        for _ in range(60):
            self.alive()
            try:
                return function()
            except (OSError, ValueError, RuntimeError) as error:
                last = error
                time.sleep(1)
        raise RuntimeError(f"readiness deadline: {last}")

    def stop(self):
        for _, process, _ in reversed(self.children):
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
        for _, process, log in reversed(self.children):
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=10)
            log.close()

    def peer_env(self, org):
        root = self.runtime / f"organizations/peerOrganizations/org{org}.example.com"
        peer = root / f"peers/peer0.org{org}.example.com"
        return dict(CORE_PEER_TLS_ENABLED="true", CORE_PEER_LOCALMSPID=f"Org{org}MSP",
                    CORE_PEER_TLS_ROOTCERT_FILE=str(peer / "tls/ca.crt"),
                    CORE_PEER_TLS_SERVERHOSTOVERRIDE="localhost",
                    CORE_PEER_MSPCONFIGPATH=str(root / f"users/Admin@org{org}.example.com/msp"),
                    CORE_PEER_ADDRESS=f"127.0.0.1:{PEER_PORTS[org - 1]}")

    def peer(self, org, *args):
        return self.run(["peer", *args], self.peer_env(org))

    def rpc(self, method, params=None):
        result = http_json("http://127.0.0.1:18545", dict(jsonrpc="2.0", id=1, method=method, params=params or []))
        if "error" in result:
            raise RuntimeError(f"Anvil RPC failed: {result['error']}")
        return result["result"]

    def execute(self, source_snapshot=None):
        self.stage = "build"
        for module, name in (("chaincode/e2epcis", "chaincode"), ("gateway", "gateway")):
            self.run(["go", "test", "-mod=readonly", "./..."], cwd=self.repo / "infra/fabric" / module)
            self.run(["go", "build", "-mod=readonly", "-o", self.runtime / name, "."], cwd=self.repo / "infra/fabric" / module)
        self.stage = "crypto-and-channel"
        crypto = self.runtime / "crypto-config.yaml"
        crypto.write_text(crypto_config(self.repo / "infra/fabric/raft/crypto-config.yaml"))
        self.run(["cryptogen", "generate", "--config", crypto,
                  "--output", self.runtime / "organizations"])
        (self.runtime / "configtx.yaml").write_text(configtx(self.repo / "infra/fabric/raft/configtx.yaml", self.runtime))
        block = self.runtime / "channel.block"
        self.run(["configtxgen", "-configPath", self.runtime, "-profile", "E2Raft", "-channelID", CHANNEL, "-outputBlock", block])
        self.stage = "orderers"
        for n, (port, admin) in enumerate(zip(ORDERER_PORTS, ADMIN_PORTS), 1):
            root = self.runtime / f"organizations/ordererOrganizations/example.com/orderers/orderer{n}.example.com"
            tls = root / "tls"
            env = dict(ORDERER_GENERAL_LISTENADDRESS="127.0.0.1", ORDERER_GENERAL_LISTENPORT=str(port),
                       ORDERER_GENERAL_LOCALMSPID="OrdererMSP", ORDERER_GENERAL_LOCALMSPDIR=str(root / "msp"),
                       ORDERER_GENERAL_TLS_ENABLED="true", ORDERER_GENERAL_TLS_PRIVATEKEY=str(tls / "server.key"),
                       ORDERER_GENERAL_TLS_CERTIFICATE=str(tls / "server.crt"), ORDERER_GENERAL_TLS_ROOTCAS=f"[{tls / 'ca.crt'}]",
                       ORDERER_GENERAL_CLUSTER_CLIENTCERTIFICATE=str(tls / "server.crt"),
                       ORDERER_GENERAL_CLUSTER_CLIENTPRIVATEKEY=str(tls / "server.key"),
                       ORDERER_GENERAL_CLUSTER_ROOTCAS=f"[{tls / 'ca.crt'}]", ORDERER_GENERAL_BOOTSTRAPMETHOD="none",
                       ORDERER_CHANNELPARTICIPATION_ENABLED="true", ORDERER_ADMIN_LISTENADDRESS=f"127.0.0.1:{admin}",
                       ORDERER_ADMIN_TLS_ENABLED="true", ORDERER_ADMIN_TLS_CERTIFICATE=str(tls / "server.crt"),
                       ORDERER_ADMIN_TLS_PRIVATEKEY=str(tls / "server.key"), ORDERER_ADMIN_TLS_ROOTCAS=f"[{tls / 'ca.crt'}]",
                       ORDERER_ADMIN_TLS_CLIENTROOTCAS=f"[{tls / 'ca.crt'}]", ORDERER_OPERATIONS_LISTENADDRESS=f"127.0.0.1:{19440+n}",
                       ORDERER_FILELEDGER_LOCATION=str(self.runtime / f"orderer{n}-ledger"),
                       ORDERER_CONSENSUS_WALDIR=str(self.runtime / f"orderer{n}-wal"),
                       ORDERER_CONSENSUS_SNAPDIR=str(self.runtime / f"orderer{n}-snap"))
            self.start(f"orderer{n}", ["orderer"], env)
            self.retry(lambda a=admin, t=tls: self.run(["osnadmin", "channel", "join", "--channelID", CHANNEL,
                       "--config-block", block, "-o", f"127.0.0.1:{a}", "--ca-file", t / "ca.crt",
                       "--client-cert", t / "server.crt", "--client-key", t / "server.key"]))
        self.stage = "peers"
        builder = self.repo / "infra/fabric/native/ccaas_builder"
        package_ids = []
        for org in (1, 2):
            root = self.runtime / f"organizations/peerOrganizations/org{org}.example.com/peers/peer0.org{org}.example.com"
            port = PEER_PORTS[org - 1]
            env = self.peer_env(org) | dict(CORE_PEER_ID=f"peer0.org{org}.example.com",
                    CORE_PEER_LISTENADDRESS=f"127.0.0.1:{port}", CORE_PEER_CHAINCODELISTENADDRESS=f"127.0.0.1:{port+10}",
                    CORE_PEER_CHAINCODEADDRESS=f"127.0.0.1:{port+10}", CORE_PEER_MSPCONFIGPATH=str(root / "msp"),
                    CORE_PEER_TLS_CERT_FILE=str(root / "tls/server.crt"), CORE_PEER_TLS_KEY_FILE=str(root / "tls/server.key"),
                    CORE_PEER_FILESYSTEMPATH=str(self.runtime / f"peer{org}-ledger"),
                    CORE_LEDGER_SNAPSHOTS_ROOTDIR=str(self.runtime / f"peer{org}-snapshots"),
                    CORE_PEER_GOSSIP_BOOTSTRAP=f"127.0.0.1:{port}", CORE_PEER_GOSSIP_EXTERNALENDPOINT=f"127.0.0.1:{port}",
                    CORE_OPERATIONS_LISTENADDRESS=f"127.0.0.1:{19450+org}",
                    CORE_VM_ENDPOINT="", CORE_CHAINCODE_EXECUTETIMEOUT="300s",
                    CORE_CHAINCODE_EXTERNALBUILDERS=json.dumps([dict(name="eudr-ccaas", path=str(builder))]))
            self.start(f"peer{org}", ["peer", "node", "start"], env)
            self.retry(lambda o=org: self.peer(o, "channel", "join", "-b", str(block)))
            package = self.runtime / f"chaincode-org{org}.tgz"
            package_id = package_chaincode(package, CC_PORTS[org - 1], (root / "tls/ca.crt").read_text())
            package_ids.append(package_id)
            self.start(f"chaincode{org}", [self.runtime / "chaincode"], dict(
                CHAINCODE_SERVER_ADDRESS=f"127.0.0.1:{CC_PORTS[org - 1]}", CHAINCODE_ID=package_id,
                CHAINCODE_TLS_CERT=str(root / "tls/server.crt"), CHAINCODE_TLS_KEY=str(root / "tls/server.key")))
            self.peer(org, "lifecycle", "chaincode", "install", str(package))
        ca = self.runtime / "organizations/ordererOrganizations/example.com/orderers/orderer1.example.com/tls/ca.crt"
        orderer_args = ["-o", "127.0.0.1:17050", "--ordererTLSHostnameOverride", "localhost", "--tls", "--cafile", str(ca)]
        definition = ["--channelID", CHANNEL, "--name", "e2epcis", "--version", "1.0", "--sequence", "1", "--signature-policy", POLICY]
        self.stage = "endorsement-lifecycle"
        for org, package_id in enumerate(package_ids, 1):
            self.retry(lambda o=org, p=package_id: self.peer(o, "lifecycle", "chaincode", "approveformyorg",
                       *orderer_args, *definition, "--package-id", p, "--waitForEvent"))
        ready = json.loads(self.peer(1, "lifecycle", "chaincode", "checkcommitreadiness", *definition, "--output", "json"))
        if not all(ready["approvals"].get(f"Org{o}MSP") for o in (1, 2)):
            raise RuntimeError("both organizations did not approve chaincode")
        peers = []
        for org in (1, 2):
            peers += ["--peerAddresses", f"127.0.0.1:{PEER_PORTS[org-1]}", "--tlsRootCertFiles", self.peer_env(org)["CORE_PEER_TLS_ROOTCERT_FILE"]]
        self.peer(1, "lifecycle", "chaincode", "commit", *orderer_args, *definition, *peers, "--waitForEvent")
        definitions = [json.loads(self.peer(org, "lifecycle", "chaincode", "querycommitted", "--channelID", CHANNEL,
                                           "--name", "e2epcis", "--output", "json")) for org in (1, 2)]
        self.stage = "gateway-and-anvil"
        self.start("gateway", [self.runtime / "gateway"], dict(
            FABRIC_CRYPTO_ROOT=str(self.runtime / "organizations/peerOrganizations/org1.example.com"),
            FABRIC_CHANNEL=CHANNEL, FABRIC_PEER_ENDPOINT="dns:///127.0.0.1:17051", FABRIC_GATEWAY_PEER="localhost",
            GATEWAY_LISTEN="127.0.0.1:18080"))
        self.start("anvil", ["anvil", "--host", "127.0.0.1", "--port", "18545", "--silent"], {})
        self.retry(lambda: http_json("http://127.0.0.1:18080/health"))
        chain_id = self.retry(lambda: self.rpc("eth_chainId"))
        self.stage = "real-commit-readback"
        event = bytearray(86)
        event[0] = 1
        event[1:9] = SMOKE_EVENT_ID.to_bytes(8, "big")
        digest = hashlib.sha256(event).hexdigest()
        payload = dict(canonicalEvent=base64.b64encode(event).decode(), digest=digest)
        created = http_json("http://127.0.0.1:18080/events", payload)
        readback = http_json(f"http://127.0.0.1:18080/events/{SMOKE_EVENT_ID}")
        if created != readback or readback != payload | {"eventId": str(SMOKE_EVENT_ID)}:
            raise RuntimeError("Gateway committed event differs from readback")
        try:
            http_json("http://127.0.0.1:18080/events", payload)
        except HTTPError as error:
            if error.code != 409:
                raise
            duplicate_rejected = True
        else:
            raise RuntimeError("duplicate event was accepted")
        peer_records, ledger_info = [], []
        for org in (1, 2):
            record = json.loads(self.peer(org, "chaincode", "query", "-C", CHANNEL, "-n", "e2epcis",
                                         "-c", json.dumps({"Args": ["ReadEvent", str(SMOKE_EVENT_ID)]})))
            if record != readback:
                raise RuntimeError(f"peer{org} ledger readback mismatch")
            peer_records.append(record)
            info = self.peer(org, "channel", "getinfo", "-c", CHANNEL)
            ledger_info.append(json.loads(info[info.index("{"):]))
        self.stage = "anvil-transaction"
        accounts = self.rpc("eth_accounts")
        tx_hash = self.rpc(
            "eth_sendTransaction", [{"from": accounts[0], "to": accounts[1], "value": "0x0", "data": "0x" + digest, "gas": "0x186a0"}])
        receipt = wait_receipt(self.rpc, tx_hash)
        tx = self.rpc("eth_getTransactionByHash", [tx_hash])
        if not receipt or receipt["status"] != "0x1" or tx["input"] != "0x" + digest:
            raise RuntimeError("Anvil transaction receipt/data verification failed")
        self.alive()
        binaries = {}
        for path in [self.runtime / "chaincode", self.runtime / "gateway", self.tools / "fabric/bin/peer",
                     self.tools / "fabric/bin/orderer", self.tools / "foundry/anvil"]:
            binaries[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
        self.stage = "completed"
        return dict(evidenceClass="native-topology-diagnostic", formalComplete=False, proofGenerated=False,
                    sp1AnchorRun=False, topology="Fabric 2 org / 2 peer / 3 Raft, Gateway, Anvil; native TLS",
                    jobId=os.environ["SLURM_JOB_ID"], computeHost=socket.gethostname(),
                    endorsementPolicy=POLICY, committedDefinitions=definitions, event=readback,
                    bothPeerReadbacksMatch=True, ledgerInfo=ledger_info, duplicateRejected=duplicate_rejected,
                    anvilChainId=chain_id, anvilTransactionHash=tx_hash, anvilReceipt=receipt, binarySHA256=binaries,
                    sourceSnapshot=source_snapshot if source_snapshot is not None else json.loads((self.repo / "submission.json").read_text()),
                    processEvidence=[dict(name=name, pid=process.pid) for name, process, _ in self.children],
                    configtxSHA256=hashlib.sha256((self.runtime / "configtx.yaml").read_bytes()).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--tools", type=Path, required=True)
    args = parser.parse_args()
    require_allocation()
    os.umask(0o077)
    with open("/tmp/eudr-hpc-topology.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        create_runtime(args.runtime)
        check_ports([*ORDERER_PORTS, *ADMIN_PORTS, *PEER_PORTS, *CC_PORTS, 17061, 19061,
                     19441, 19442, 19443, 19451, 19452, 18080, 18545])
        diagnostic = Diagnostic(args.repo.resolve(), args.runtime.resolve(), args.tools.resolve())
        result = dict(formalComplete=False, evidenceClass="native-topology-diagnostic", jobId=os.environ["SLURM_JOB_ID"])
        try:
            result.update(diagnostic.execute(), exitCode=0)
        except BaseException as error:
            result.update(stage=diagnostic.stage, exitCode=1, error=str(error))
            raise
        finally:
            try:
                diagnostic.stop()
            finally:
                (args.runtime / "result.json").write_text(json.dumps(result, indent=2) + "\n")
                print("NATIVE_DIAGNOSTIC_RESULT " + json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
