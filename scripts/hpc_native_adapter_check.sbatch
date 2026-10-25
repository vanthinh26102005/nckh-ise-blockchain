#!/usr/bin/env bash
#SBATCH --job-name=eudr-native-adapter
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --qos=mig2-35
#SBATCH --gres=gpu:2g.35gb:1
#SBATCH --nodelist=h200node01
#SBATCH --nodes=1
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=64G
#SBATCH --time=00:30:00
#SBATCH --output=/datastore/dungtrt/eudr-nckh/logs/eudr-native-adapter-%j.out
#SBATCH --error=/datastore/dungtrt/eudr-nckh/logs/eudr-native-adapter-%j.err
set -euo pipefail
umask 077
: "${NATIVE_ADAPTER_CAMPAIGN:?staged source required}"
: "${NATIVE_ADAPTER_SOURCE_SHA:?manifest digest required}"
ROOT=/datastore/dungtrt/eudr-nckh
source "$ROOT/campaigns/sp1-readiness-20261025T061740Z/runtime-env.sh"
export EUDR_RUN_ROOT="$ROOT/runs/$SLURM_JOB_ID-native-adapter"
export SOURCE_REVISION=a78e351488929a47e727d36aa9988c7fcf80427d
test "$(hostname)" = h200node01
test ! -e "$EUDR_RUN_ROOT"
mkdir -m 700 "$EUDR_RUN_ROOT"
mkdir -m 700 "$EUDR_RUN_ROOT/output"
test "$(sha256sum "$NATIVE_ADAPTER_CAMPAIGN/source/source-SHA256SUMS" | cut -d' ' -f1)" = "$NATIVE_ADAPTER_SOURCE_SHA"
cd "$NATIVE_ADAPTER_CAMPAIGN/source"
sha256sum --check source-SHA256SUMS
git clone --no-hardlinks --no-checkout "$ROOT/repo" "$EUDR_RUN_ROOT/workspace"
git -C "$EUDR_RUN_ROOT/workspace" checkout --detach "$SOURCE_REVISION"
test -z "$(git -C "$EUDR_RUN_ROOT/workspace" status --porcelain --untracked-files=all)"
cp -a "$NATIVE_ADAPTER_CAMPAIGN/source/." "$EUDR_RUN_ROOT/workspace/"
cd "$EUDR_RUN_ROOT/workspace"
sha256sum --check source-SHA256SUMS
cp source-SHA256SUMS submission.json "$EUDR_RUN_ROOT/output/"
python3 -m unittest discover -s scripts -p test_hpc_native.py -v
command -v flock >/dev/null
exec 9>/tmp/eudr-hpc-topology.lock
flock -n 9
python3 - <<'CHECK'
from pathlib import Path
import json, os, socket, sys
sys.path.insert(0, 'scripts')
from e4_preflight import verify_topology
from native_topology import running_stack, verify_native_topology, GATEWAY, ANVIL
repo = Path.cwd()
run = Path(os.environ['EUDR_RUN_ROOT'])
result = dict(evidenceClass='native-adapter-diagnostic', formalComplete=False, proofGenerated=False,
              sourceDirty=True, parentSourceRevision=os.environ['SOURCE_REVISION'],
              sourceManifestSHA256=os.environ['NATIVE_ADAPTER_SOURCE_SHA'],
              jobId=os.environ['SLURM_JOB_ID'], computeHost=socket.gethostname(), exitCode=1)
try:
    try:
        with running_stack(repo, run, Path('/datastore/dungtrt/eudr-nckh/tools/native-topology-v1'), os.environ['SOURCE_REVISION']) as env:
            os.environ.update(env)
            observed = verify_topology(GATEWAY, ANVIL)
            result['liveTopologyVerified'] = observed['runtime'] == 'native'
            owner = json.loads((run / 'native-topology-owner.json').read_text())
            processes = owner['processes']
            owner['processes']['gateway']['startTicks'] += 1
            stale = run / 'stale-owner-test.json'
            stale.write_text(json.dumps(owner))
            try:
                verify_native_topology(stale, GATEWAY, ANVIL)
            except RuntimeError:
                result['staleProcessRejected'] = True
            else:
                raise RuntimeError('stale native process identity was accepted')
            try:
                verify_topology('http://127.0.0.1:8080', ANVIL)
            except RuntimeError:
                result['wrongEndpointRejected'] = True
            else:
                raise RuntimeError('wrong native endpoint was accepted')
            raise RuntimeError('expected caller failure for cleanup test')
    except RuntimeError as error:
        if str(error) != 'expected caller failure for cleanup test':
            raise
    for record in processes.values():
        try:
            os.kill(record['pid'], 0)
        except ProcessLookupError:
            continue
        raise RuntimeError('owned process survived exception cleanup')
    result.update(exceptionCleanupVerified=True, exitCode=0)
except BaseException as error:
    result['error'] = str(error)
    raise
finally:
    (run / 'output/adapter-check.json').write_text(json.dumps(result, indent=2) + '\n')
    print('NATIVE_ADAPTER_CHECK ' + json.dumps(result), flush=True)
CHECK
