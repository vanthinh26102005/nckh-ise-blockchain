//! Patched-source feasibility pilot; does not produce a formal gate manifest.
use anyhow::{anyhow, bail, Context, Result};
use eudr_policy::{evaluate, nullifier_index, SparseNullifierMap};
use serde_json::{json, Value};
use sp1_sdk::{
    blocking::{Prover, ProverClient},
    HashableKey, ProvingKey, SP1PublicValues,
};
use std::{fs::OpenOptions, io::Write, path::PathBuf, time::Instant};

fn phases(t: &sp1_e2e::proof_timing::ProofTiming) -> Value {
    json!({"preparationMs":t.preparation_ms,"sdkProveMs":t.sdk_prove_ms,
        "verifyAndPublicValuesMs":t.verify_and_public_values_ms})
}

#[cfg(feature = "cuda")]
fn main() -> Result<()> {
    let root = PathBuf::from(std::env::var("EUDR_RUN_ROOT")?).canonicalize()?;
    let host = sp1_e2e::compute_host().map_err(|e| anyhow!(e))?;
    if host != "h200node01"
        || !root.is_absolute()
        || root.starts_with(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .ancestors()
                .nth(3)
                .context("checkout")?,
        )
    {
        bail!("pilot requires private output outside checkout on h200node01");
    }
    let job: u64 = std::env::var("SLURM_JOB_ID")?.parse()?;
    let epoch = 202_610_250_000_u64
        .checked_add(job)
        .context("epoch overflow")?;
    sp1_e2e::cuda_runtime::with_cuda_runtime(|| run(root, epoch))
}

#[cfg(not(feature = "cuda"))]
fn main() -> Result<()> {
    bail!("native aggregate pilot requires --features cuda")
}

#[cfg(feature = "cuda")]
fn run(root: PathBuf, epoch: u64) -> Result<()> {
    let mut metrics = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join("output/e1-native-aggregate.jsonl"))?;
    let mut record = |stage: &str, fields: Value| -> Result<()> {
        let mut value = json!({"stage":stage,"evidenceClass":"native-aggregate-pilot",
            "sourceRevision":sp1_e2e::source_revision(),"sourceDirty":true,
            "formalComplete":false,"cpuCudaABComplete":false,"prover":"cuda","eventsPerLot":8,"repetitions":1});
        value
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().context("metric object")?.clone());
        writeln!(metrics, "{value}")?;
        metrics.flush()?;
        eprintln!("E1_NATIVE_AGGREGATE_STAGE {stage}");
        Ok(())
    };
    record("setup-start", json!({}))?;
    let started = Instant::now();
    let client = ProverClient::builder().cuda().build();
    let leaf = sp1_e2e::setup_policy_prover(&client).map_err(|e| anyhow!(e))?;
    let aggregate = sp1_e2e::setup_epoch_prover(&client).map_err(|e| anyhow!(e))?;
    record(
        "setup",
        json!({"setupMs":started.elapsed().as_secs_f64()*1000.0}),
    )?;
    let planned: Vec<_> = (0..2_u64)
        .map(|offset| {
            let lot = epoch * 2 + offset;
            sp1_e2e::benchmark_events_for_lot(epoch, epoch, lot, epoch * 128 + offset * 8, 8)
                .map(|events| (lot, events))
                .map_err(|e| anyhow!(e))
        })
        .collect::<Result<_>>()?;
    let all: Vec<_> = planned
        .iter()
        .flat_map(|(_, events)| events.clone())
        .collect();
    let registry = sp1_e2e::benchmark_registry(epoch, &all).map_err(|e| anyhow!(e))?;
    let policy = json!({"protocolVersion":2,"sourceRevision":sp1_e2e::source_revision(),
        "leafProgramVKey":leaf.verifying_key().bytes32(),"aggregateProgramVKey":aggregate.verifying_key().bytes32(),
        "leafVKeyDigest":format!("0x{}",hex::encode(leaf.verifying_key().hash_bytes())),
        "aggregateVKeyDigest":format!("0x{}",hex::encode(aggregate.verifying_key().hash_bytes())),
        "certificateRoot":format!("0x{}",hex::encode(registry.root())),
        "polygonCommitment":format!("0x{}",hex::encode(eudr_policy::polygon_commitment(&registry.polygon,registry.polygon_nonce))),
        "evidenceClass":"native-aggregate-pilot","formalComplete":false});
    let policy_path = root.join("output/pilot-policy.json");
    sp1_e2e::write_private_archive(&policy_path, &serde_json::to_vec_pretty(&policy)?)
        .map_err(|e| anyhow!(e))?;
    std::env::set_var("POLICY_MANIFEST", &policy_path);
    sp1_e2e::require_registry_configuration(
        &registry,
        &leaf.verifying_key().bytes32(),
        &aggregate.verifying_key().bytes32(),
        leaf.verifying_key().hash_bytes(),
        aggregate.verifying_key().hash_bytes(),
    )
    .map_err(|e| anyhow!(e))?;
    let gateway = sp1_e2e::http::FabricGateway::from_url("http://127.0.0.1:18080")?;
    let mut nullifiers = SparseNullifierMap::default();
    let old_root = nullifiers.root();
    let mut proofs = Vec::new();
    let mut leaf_phases = Vec::new();
    for (lot, mut events) in planned {
        for witness in &mut events {
            gateway.post_event(&witness.event_bytes)?;
            witness.event_bytes = gateway.read_committed_event(&witness.event_bytes)?;
        }
        let secret = sp1_e2e::benchmark_nullifier_key(epoch, lot);
        let index = nullifier_index(lot, secret);
        let input = sp1_e2e::policy_input_from_events(
            epoch,
            lot,
            events,
            nullifiers.root(),
            secret,
            nullifiers.empty_path(index).map_err(|e| anyhow!("{e:?}"))?,
            &registry,
            sp1_e2e::benchmark_owner(epoch),
            sp1_e2e::benchmark_batch_nonce(epoch, lot),
        )
        .map_err(|e| anyhow!(e))?;
        let expected = evaluate(&input).map_err(|e| anyhow!("{e:?}"))?;
        record("leaf-start", json!({"lotId":lot}))?;
        let (proof, timing) =
            sp1_e2e::prove_policy_compressed_measured_with(&client, &leaf, &input)
                .map_err(|e| anyhow!(e))?;
        let bytes = serde_json::to_vec(&proof)?;
        sp1_e2e::write_private_archive(&root.join(format!("private/leaf-{lot}.json")), &bytes)
            .map_err(|e| anyhow!(e))?;
        leaf_phases.push(phases(&timing));
        nullifiers.insert(index).map_err(|e| anyhow!("{e:?}"))?;
        if nullifiers.root() != expected.new_nullifier_root {
            bail!("host nullifier transition mismatch");
        }
        record(
            "leaf",
            json!({"lotId":lot,"measurement":phases(&timing),"serializedProofBytes":bytes.len(),
            "proofGenerated":true,"localVerification":"passed","publicValuesMatchHost":true}),
        )?;
        proofs.push(proof);
    }
    let mut tampered = proofs[0].clone();
    let mut values = tampered.public_values.to_vec();
    values[96] ^= 1;
    tampered.public_values = SP1PublicValues::from(&values);
    if client.verify(&tampered, leaf.verifying_key(), None).is_ok() {
        bail!("tampered child accepted");
    }
    record("aggregate-start", json!({}))?;
    let (proof, timing) = sp1_e2e::prove_epoch_measured_with(&client, &aggregate, &leaf, proofs)
        .map_err(|e| anyhow!(e))?;
    if proof.public_values.as_slice()[64..96] != nullifiers.root() {
        bail!("aggregate root mismatch");
    }
    let fixture = json!({"protocolVersion":2,"sourceRevision":sp1_e2e::source_revision(),"verificationKind":"sp1-groth16",
        "vkey":policy["aggregateProgramVKey"],"leafVKeyDigest":policy["leafVKeyDigest"],"aggregateVKeyDigest":policy["aggregateVKeyDigest"],
        "certificateRoot":policy["certificateRoot"],"polygonCommitment":policy["polygonCommitment"],
        "publicValues":format!("0x{}",hex::encode(proof.public_values.as_slice())),"proof":format!("0x{}",hex::encode(proof.bytes())),
        "epochId":epoch.to_string(),"oldNullifierRoot":format!("0x{}",hex::encode(old_root)),
        "newNullifierRoot":format!("0x{}",hex::encode(nullifiers.root())),"fabricEventsReadback":16,
        "tamperedChildRejected":true,"leafProofPhases":leaf_phases,"aggregateProofPhases":phases(&timing),
        "groth16WrappingMs":null,"formalComplete":false,"evidenceClass":"native-aggregate-pilot"});
    sp1_e2e::write_private_archive(
        &root.join("private/aggregate-proof.json"),
        &serde_json::to_vec_pretty(&fixture)?,
    )
    .map_err(|e| anyhow!(e))?;
    record(
        "aggregate",
        json!({"measurement":phases(&timing),"groth16ProofBytes":proof.bytes().len(),
        "groth16WrappingMs":null,"proofGenerated":true,"localVerification":"passed","publicValuesMatchHost":true,
        "phaseBoundary":"preparation includes child verification; sdkProveMs includes recursive proving and Groth16 wrapping; verifyAndPublicValuesMs excludes proving"}),
    )?;
    Ok(())
}
