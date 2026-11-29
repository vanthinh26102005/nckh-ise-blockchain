"""Owned native Fabric lifecycle and live topology observation on Slurm."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess

from native_stack import (ADMIN_PORTS, CC_PORTS, ORDERER_PORTS, PEER_PORTS, CHANNEL,
                          Diagnostic, check_ports, configtx, create_runtime, http_json,
                          require_allocation)

PROC = Path('/proc')
GATEWAY = 'http://127.0.0.1:18080'
ANVIL = 'http://127.0.0.1:18545'
ANCHOR = 'http://127.0.0.1:18546'


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def process_identity(pid):
    root = PROC / str(pid)
    fields = (root / 'stat').read_text().rsplit(')', 1)[1].split()
    if fields[0] in ('Z', 'X'):
        raise RuntimeError('native process is no longer running')
    executable = (root / 'exe').resolve(strict=True)
    return dict(pid=pid, startTicks=int(fields[19]), uid=root.stat().st_uid,
                executable=str(executable), executableSHA256=sha(executable))


def check_process(record, expected):
    actual = process_identity(record['pid'])
    if actual != record or actual['uid'] != os.getuid() or actual['executable'] != str(expected.resolve()):
        raise RuntimeError('native process identity changed or belongs to another owner/binary')


def validate_channel(block):
    groups = block['data']['data'][0]['payload']['data']['config']['channel_group']['groups']
    consensus = groups['Orderer']['values']['ConsensusType']['value']
    members = consensus.get('metadata', {}).get('consenters', [])
    if (consensus.get('type') != 'etcdraft' or len(members) != 3
            or {(m.get('host'), m.get('port')) for m in members}
            != {('127.0.0.1', p) for p in ORDERER_PORTS}):
        raise ValueError('native channel must contain three distinct configured Raft consenters')
    if set(groups['Application']['groups']) != {'Org1MSP', 'Org2MSP'}:
        raise ValueError('native channel must contain exactly two application organizations')


def command_json(argv, env):
    result = subprocess.run(list(map(str, argv)), env=env, text=True,
                            capture_output=True, check=True, timeout=30)
    return json.loads(result.stdout[result.stdout.index('{'):])


def verify_native_topology(state_path, fabric_gateway, anvil_rpc):
    require_allocation()
    state = json.loads(Path(state_path).read_text())
    if (state.get('kind') != 'native-topology-owner' or state.get('jobId') != os.environ['SLURM_JOB_ID']
            or state.get('computeHost') != socket.gethostname()
            or state.get('sourceRevision') != os.environ.get('SOURCE_REVISION')
            or fabric_gateway != GATEWAY or anvil_rpc != ANVIL):
        raise RuntimeError('native topology source/allocation/host/endpoints differ from this job')
    runtime, tools, repo = (Path(state[k]).resolve() for k in ('runtime', 'tools', 'repo'))
    run = Path(os.environ['EUDR_RUN_ROOT']).resolve()
    if not runtime.is_relative_to(run) or runtime.is_relative_to(repo) or not repo.is_relative_to(run):
        raise RuntimeError('native runtime must belong to the private allocation, outside source')
    expected = {**{f'orderer{n}': tools / 'fabric/bin/orderer' for n in (1, 2, 3)},
                **{f'peer{n}': tools / 'fabric/bin/peer' for n in (1, 2)},
                **{f'chaincode{n}': runtime / 'chaincode' for n in (1, 2)},
                'gateway': runtime / 'gateway', 'anvil': tools / 'foundry/anvil'}
    processes = state['processes']
    if set(processes) != set(expected):
        raise RuntimeError('native topology is missing owned Fabric/Gateway/Anvil processes')
    cgroup = (PROC / 'self/cgroup').read_bytes()
    for name, executable in expected.items():
        check_process(processes[name], executable)
        if (PROC / str(processes[name]['pid']) / 'cgroup').read_bytes() != cgroup:
            raise RuntimeError('native process is outside this allocation cgroup')
    if ((runtime / 'configtx.yaml').read_text() != configtx(repo / 'infra/fabric/raft/configtx.yaml', runtime)
            or sha(runtime / 'channel.block') != state['channelBlockSHA256']):
        raise RuntimeError('native channel configuration changed after startup')
    env = dict(os.environ, FABRIC_CFG_PATH=str(tools / 'fabric/config'))
    block = command_json([tools / 'fabric/bin/configtxgen', '-inspectBlock', runtime / 'channel.block'], env)
    validate_channel(block)
    for n, port in enumerate(ADMIN_PORTS, 1):
        tls = runtime / f'organizations/ordererOrganizations/example.com/orderers/orderer{n}.example.com/tls'
        channel = command_json([tools / 'fabric/bin/osnadmin', 'channel', 'list', '--channelID', CHANNEL,
                                '-o', f'127.0.0.1:{port}', '--ca-file', tls / 'ca.crt',
                                '--client-cert', tls / 'server.crt', '--client-key', tls / 'server.key'], env)
        if channel.get('status') != 'active' or channel.get('consensusRelation') != 'consenter':
            raise RuntimeError('native Raft orderer is not an active channel consenter')
    definitions, ledgers = [], []
    for org, port in enumerate(PEER_PORTS, 1):
        root = runtime / f'organizations/peerOrganizations/org{org}.example.com'
        peer_env = env | dict(CORE_PEER_TLS_ENABLED='true', CORE_PEER_LOCALMSPID=f'Org{org}MSP',
            CORE_PEER_TLS_ROOTCERT_FILE=str(root / f'peers/peer0.org{org}.example.com/tls/ca.crt'),
            CORE_PEER_TLS_SERVERHOSTOVERRIDE='localhost', CORE_PEER_ADDRESS=f'127.0.0.1:{port}',
            CORE_PEER_MSPCONFIGPATH=str(root / f'users/Admin@org{org}.example.com/msp'))
        definition = command_json([tools / 'fabric/bin/peer', 'lifecycle', 'chaincode', 'querycommitted',
                                   '--channelID', CHANNEL, '--name', 'e2epcis', '--output', 'json'], peer_env)
        if (definition.get('sequence') != 1 or definition.get('version') != '1.0'
                or definition.get('endorsement_plugin') != 'escc' or definition.get('validation_plugin') != 'vscc'
                or definition.get('validation_parameter') != 'CiwSDBIKCAISAggAEgIIARoNEgsKB09yZzFNU1AQAxoNEgsKB09yZzJNU1AQAw=='
                or definition.get('approvals') != {'Org1MSP': True, 'Org2MSP': True}):
            raise RuntimeError('native peer endorsement definition differs from the two-org AND policy')
        definitions.append(definition)
        ledgers.append(command_json([tools / 'fabric/bin/peer', 'channel', 'getinfo', '-c', CHANNEL], peer_env))
    if definitions[0] != definitions[1] or ledgers[0] != ledgers[1] or ledgers[0].get('height', 0) < 5:
        raise RuntimeError('native peers do not agree on committed channel/ledger state')
    if http_json(GATEWAY + '/health').get('status') != 'ok':
        raise RuntimeError('native Fabric Gateway health check failed')
    def rpc(method):
        return http_json(ANVIL, dict(jsonrpc='2.0', id=1, method=method, params=[])).get('result')
    chain, version = rpc('eth_chainId'), rpc('web3_clientVersion')
    if chain != '0x7a69' or not isinstance(version, str) or 'anvil' not in version.lower():
        raise RuntimeError('native Anvil is not the expected chain 31337')
    return dict(runtime='native', computeHost=state['computeHost'], jobId=state['jobId'],
                sourceRevision=state['sourceRevision'], fabricProcesses=processes,
                channelBlockSHA256=state['channelBlockSHA256'], committedDefinitions=definitions,
                ledgerInfo=ledgers, anvilChainId=chain, anvilClientVersion=version)


@contextmanager
def running_stack(repo, run, tools, revision, *, policy_manifest=None):
    require_allocation()
    from native_tools import install
    if not (tools / 'ready.json').is_file():
        raise RuntimeError('prepare and verify native_tools before formal job execution')
    install(tools)
    runtime = run / 'native-runtime'
    create_runtime(runtime)
    check_ports([*ORDERER_PORTS, *ADMIN_PORTS, *PEER_PORTS, *CC_PORTS, 17061, 19061,
                 19441, 19442, 19443, 19451, 19452, 18080, 18545,
                 *([18546] if policy_manifest is not None else [])])
    stack = Diagnostic(repo, runtime, tools)
    def terminate(*_):
        raise SystemExit(143)
    previous = signal.signal(signal.SIGTERM, terminate)
    try:
        snapshot = dict(sourceRevision=revision,
                        sourceDirty=bool(subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=all'], cwd=repo)))
        diagnostic = stack.execute(source_snapshot=snapshot)
        (run / 'output/native-startup.json').write_text(json.dumps(diagnostic, indent=2) + '\n')
        state = dict(kind='native-topology-owner', jobId=os.environ['SLURM_JOB_ID'],
                     computeHost=socket.gethostname(), sourceRevision=revision,
                     runtime=str(runtime), tools=str(tools), repo=str(repo),
                     channelBlockSHA256=sha(runtime / 'channel.block'),
                     processes={name: process_identity(process.pid) for name, process, _ in stack.children})
        path = run / 'native-topology-owner.json'
        path.write_text(json.dumps(state, indent=2) + '\n')
        evidence = verify_native_topology(path, GATEWAY, ANVIL)
        (run / 'output/native-topology.json').write_text(json.dumps(evidence, indent=2) + '\n')
        env = dict(EUDR_TOPOLOGY_RUNTIME='native', EUDR_NATIVE_TOPOLOGY=str(path), ANVIL_RPC=ANVIL)
        if policy_manifest is not None:
            stack.start('anchor', ['node', repo / 'contracts/test/anvil_sp1_anchor_server.mjs'],
                        dict(POLICY_MANIFEST=str(policy_manifest.resolve()), ANVIL_RPC=ANVIL,
                             E2_ANCHOR_LISTEN='127.0.0.1:18546'))
            def anchor_ready():
                health = http_json(ANCHOR + '/health')
                if (health.get('status') != 'ok' or health.get('protocolVersion') != 2
                        or health.get('verificationKind') != 'sp1-groth16'
                        or not health.get('registry')):
                    raise RuntimeError('native anchor did not initialize the trusted policy registry')
                return health
            health = stack.retry(anchor_ready)
            (run / 'output/native-anchor.json').write_text(json.dumps(dict(
                sourceRevision=revision, jobId=os.environ['SLURM_JOB_ID'], computeHost=socket.gethostname(),
                endpoint=ANCHOR, policyManifestSHA256=sha(policy_manifest), health=health,
                process=process_identity(stack.children[-1][1].pid)), indent=2) + '\n')
            env['EUDR_ANCHOR_SERVER'] = ANCHOR
        yield env
        stack.alive()
    finally:
        try:
            stack.stop()
        finally:
            signal.signal(signal.SIGTERM, previous)
