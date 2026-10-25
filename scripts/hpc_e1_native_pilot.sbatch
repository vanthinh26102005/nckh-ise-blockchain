#!/usr/bin/env bash
#SBATCH --job-name=eudr-e1-native-pilot
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --qos=mig2-35
#SBATCH --gres=gpu:2g.35gb:1
#SBATCH --nodelist=h200node01
#SBATCH --nodes=1
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=64G
#SBATCH --time=02:00:00
#SBATCH --output=/datastore/dungtrt/eudr-nckh/logs/eudr-e1-native-pilot-%j.out
#SBATCH --error=/datastore/dungtrt/eudr-nckh/logs/eudr-e1-native-pilot-%j.err
set -euo pipefail
umask 077
: "${E1_NATIVE_CAMPAIGN:?staged source required}"
: "${E1_NATIVE_SOURCE_SHA:?selected source manifest hash required}"
ROOT=/datastore/dungtrt/eudr-nckh
source "$ROOT/campaigns/sp1-readiness-20261025T061740Z/runtime-env.sh"
module load cuda12.9/toolkit/12.9.1
export CARGO_TARGET_DIR="$ROOT/cache/sp1-target-a78e351-cuda"
export CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=2 GOMAXPROCS=2 CMAKE_BUILD_PARALLEL_LEVEL=2
export BINDGEN_EXTRA_CLANG_ARGS="-isystem $(gcc -print-file-name=include)"
unset SOURCE_REVISION SP1_DUMP
export EUDR_RUN_ROOT="$ROOT/runs/$SLURM_JOB_ID-e1-native-pilot"
test "$(hostname)" = h200node01
test ! -e "$EUDR_RUN_ROOT"
mkdir -m 700 "$EUDR_RUN_ROOT"
mkdir -m 700 "$EUDR_RUN_ROOT/output" "$EUDR_RUN_ROOT/private"
export STAGE=source-verification
finish() {
    code=$?
    trap - EXIT
    python3 - "$code" <<'RESULT'
import datetime, json, os, sys
from pathlib import Path
root = Path(os.environ['EUDR_RUN_ROOT'])
value = dict(jobId=os.environ['SLURM_JOB_ID'], stage=os.environ['STAGE'], exitCode=int(sys.argv[1]),
             evidenceClass='native-aggregate-pilot', formalComplete=False, sourceDirty=True,
             parentSourceRevision='a78e351488929a47e727d36aa9988c7fcf80427d',
             sourceManifestSHA256=os.environ['E1_NATIVE_SOURCE_SHA'],
             observedUTC=datetime.datetime.now(datetime.timezone.utc).isoformat())
(root/'output/job-result.json').write_text(json.dumps(value,indent=2)+'\n')
print('E1_NATIVE_JOB_RESULT '+json.dumps(value))
RESULT
    exit "$code"
}
trap finish EXIT
test "$(sha256sum "$E1_NATIVE_CAMPAIGN/source/source-SHA256SUMS" | cut -d' ' -f1)" = "$E1_NATIVE_SOURCE_SHA"
cd "$E1_NATIVE_CAMPAIGN/source"
sha256sum --check source-SHA256SUMS
export STAGE=clone
git clone --no-hardlinks --no-checkout "$ROOT/repo" "$EUDR_RUN_ROOT/workspace"
git -C "$EUDR_RUN_ROOT/workspace" checkout --detach a78e351488929a47e727d36aa9988c7fcf80427d
test -z "$(git -C "$EUDR_RUN_ROOT/workspace" status --porcelain --untracked-files=all)"
cp -a "$E1_NATIVE_CAMPAIGN/source/." "$EUDR_RUN_ROOT/workspace/"
cd "$EUDR_RUN_ROOT/workspace"
sha256sum --check source-SHA256SUMS
cp source-SHA256SUMS submission.json "$EUDR_RUN_ROOT/output/"
git diff --binary > "$EUDR_RUN_ROOT/output/source.patch"
export STAGE=build-and-unit-tests
cargo test --locked --release --manifest-path crates/sp1-e2e/Cargo.toml -p sp1-e2e --features cuda --lib
cargo build --locked --release --manifest-path crates/sp1-e2e/Cargo.toml -p sp1-e2e --features cuda \
    --bin e1_native_aggregate_pilot --bin e3_epoch_gate
sha256sum "$CARGO_TARGET_DIR/release/e1_native_aggregate_pilot" "$CARGO_TARGET_DIR/release/e3_epoch_gate" > "$EUDR_RUN_ROOT/output/binary-SHA256SUMS"
export STAGE=native-tools
python3 scripts/native_tools.py "$ROOT/tools/native-topology-v1"
export STAGE=native-aggregate-and-contract
/usr/bin/time -v timeout --signal=INT 105m python3 scripts/e1_native_pilot.py \
    --repo "$EUDR_RUN_ROOT/workspace" --run "$EUDR_RUN_ROOT" \
    --tools "$ROOT/tools/native-topology-v1" --binary "$CARGO_TARGET_DIR/release/e1_native_aggregate_pilot"
export STAGE=completed
