#!/usr/bin/env bash
#SBATCH --job-name=eudr-native-diag
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --qos=mig2-35
#SBATCH --gres=gpu:2g.35gb:1
#SBATCH --cpus-per-task=4
#SBATCH --mem=64G
#SBATCH --time=00:45:00
#SBATCH --output=/datastore/dungtrt/eudr-nckh/logs/eudr-native-diag-%j.out
#SBATCH --error=/datastore/dungtrt/eudr-nckh/logs/eudr-native-diag-%j.err
set -euo pipefail
umask 077
: "${NATIVE_CAMPAIGN:?private staged source required}"
ROOT=/datastore/dungtrt/eudr-nckh
source "$ROOT/campaigns/sp1-readiness-20261025T061740Z/runtime-env.sh"
export GOMAXPROCS=2
RUN="$ROOT/runs/$SLURM_JOB_ID-native-topology"
mkdir -m 700 "$RUN"
cp -a "$NATIVE_CAMPAIGN/source" "$RUN/source"
cd "$RUN/source"
sha256sum --check "$NATIVE_CAMPAIGN/source/SHA256SUMS"
python3 scripts/native_tools.py "$ROOT/tools/native-topology-v1"
python3 scripts/native_stack.py --repo "$RUN/source" --runtime "$RUN/runtime" --tools "$ROOT/tools/native-topology-v1"
