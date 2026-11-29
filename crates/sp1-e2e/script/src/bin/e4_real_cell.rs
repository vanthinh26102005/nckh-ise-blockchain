//! One paced E4 cell: Fabric -> compressed leaves -> recursive SP1 epoch -> Anvil.
use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, ValueEnum};
use e2_bench::generate_poisson_event_stream;
use eudr_policy::{evaluate, nullifier_index, SparseNullifierMap};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sp1_e2e::{
    benchmark_registry, benchmark_owner, benchmark_batch_nonce, benchmark_events_for_lot, benchmark_nullifier_key,
    http::{FabricGateway, HttpEndpoint, PostPermits},
    policy_input_from_events, prove_policy_compressed_with, prove_with,
    setup_epoch_prover, setup_policy_prover, EventWitness,
};
use sp1_sdk::{
    blocking::{Prover, ProverClient},
    HashableKey, ProvingKey, SP1ProofWithPublicValues,
};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Parser)]
struct Cli {
    #[arg(long)]
    np: u64,
    #[arg(long)]
    shipment: usize,
    #[arg(long)]
    epoch_s: u64,
    #[arg(long, default_value_t = 4)]
    epochs: u64,
    #[arg(long)]
    seed: u64,
    #[arg(long)]
    wall_time_s: Option<u64>,
    #[arg(long)]
    pacing_max_lag_ms: Option<u64>,
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    fabric_gateway: String,
    #[arg(long, default_value = "http://127.0.0.1:8546")]
    anchor_server: String,
    #[arg(long, value_enum, default_value_t = ProverKind::Cpu)]
    prover: ProverKind,
    #[arg(long, value_enum, default_value_t = Mode::Proposed)]
    mode: Mode,
    /// One bounded, accelerated CPU workload for paired local E3 acceptance.
    #[arg(long)]
    local_smoke: bool,
    /// Four nonempty bounded epochs on one CPU; accelerated ingestion for local E4 validation.
    #[arg(long, conflicts_with = "local_smoke")]
    e4_local_smoke: bool,
    #[arg(long)]
    prepare_policy_manifest: Option<std::path::PathBuf>,
    /// Inspect the deterministic synthetic schedule without proving or connecting to services.
    #[arg(long, conflicts_with_all = ["prepare_policy_manifest", "local_smoke", "e4_local_smoke"])]
    inspect_schedule: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum ProverKind {
    Cpu,
    Cuda,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum Mode {
    Proposed,
    FabricOnly,
    HashOnChain,
    VecroAdapted,
}

struct LeafTask {
    epoch_id: u64,
    lot_id: u64,
    shipment_id: u64,
    shipment_end: bool,
    events: Vec<EventWitness>,
    due_ms: Vec<u64>,
    acknowledged_at: Option<Instant>,
}

enum Message {
    Leaf(LeafTask),
    EpochEnd(u64),
}

const FABRIC_WORKERS: usize = 32;
/// Global cap on concurrent commit-waiting Fabric posts (480 events/min needs about 16).
const MAX_IN_FLIGHT_POSTS: usize = 64;

#[derive(Default)]
struct ShipmentAcknowledgements {
    latest: Option<Instant>,
    events: usize,
}

impl ShipmentAcknowledgements {
    fn add(&mut self, acknowledged: Instant, events: usize, shipment_end: bool) -> Option<(Instant, usize)> {
        self.latest = Some(self.latest.map_or(acknowledged, |latest| latest.max(acknowledged)));
        self.events += events;
        if shipment_end {
            Some((self.latest.take().unwrap(), std::mem::take(&mut self.events)))
        } else {
            None
        }
    }
}

#[derive(Default)]
struct OfferTrace(Mutex<Vec<[u64; 4]>>);

impl OfferTrace {
    #[cfg(test)]
    fn record(&self, leaf: u64, event: u64, due_ms: u64, actual_ms: u64) {
        self.0.lock().unwrap().push([leaf, event, due_ms, actual_ms]);
    }

    fn record_now(&self, leaf: u64, event: u64, due_ms: u64, started: Instant) {
        let mut rows = self.0.lock().unwrap();
        let actual_ms = started.elapsed().as_millis().try_into().unwrap_or(u64::MAX);
        rows.push([leaf, event, due_ms, actual_ms]);
    }

    fn snapshot(&self) -> Vec<[u64; 4]> {
        let mut rows = self.0.lock().unwrap().clone();
        rows.sort_unstable_by_key(|row| (row[0], row[1]));
        rows
    }
}

fn schedule_fingerprint(tasks: &[Vec<LeafTask>]) -> Result<String> {
    let schedule: Vec<[u64; 3]> = tasks.iter().flatten().enumerate()
        .flat_map(|(leaf, task)| task.due_ms.iter().enumerate()
            .map(move |(event, due)| [leaf as u64, event as u64, *due]))
        .collect();
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&schedule)?)))
}

fn schedule_summary(cli: &Cli, tasks: &[Vec<LeafTask>]) -> Result<Value> {
    let mut digest = Sha256::new();
    for witness in tasks.iter().flatten().flat_map(|task| &task.events) {
        digest.update(witness.event_bytes);
    }
    Ok(json!({"seed":cli.seed,"np":cli.np,"shipment":cli.shipment,"epoch_s":cli.epoch_s,"epochs":cli.epochs,
        "offeredEvents":tasks.iter().flatten().map(|task|task.events.len()).sum::<usize>(),
        "offeredShipments":tasks.iter().flatten().filter(|task|task.shipment_end).count(),
        "perEpochEvents":tasks.iter().map(|epoch|epoch.iter().map(|task|task.events.len()).sum::<usize>()).collect::<Vec<_>>(),
        "perEpochShipments":tasks.iter().map(|epoch|epoch.iter().filter(|task|task.shipment_end).count()).collect::<Vec<_>>(),
        "digest":bytes32_slice(&digest.finalize()),"scheduleSha256":schedule_fingerprint(tasks)?}))
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.np == 0
        || ![16, 32, 64, 128].contains(&cli.shipment)
        || cli.epoch_s == 0
        || cli.epochs == 0
    {
        bail!("invalid E4 cell axes");
    }
    validate_pacing_configuration(&cli)?;
    if cli.inspect_schedule {
        println!("{}", schedule_summary(&cli, &schedule(&cli)?)?);
        return Ok(());
    }
    if cli.local_smoke {
        validate_local_smoke(&cli)?;
    }
    if cli.e4_local_smoke {
        validate_e4_local_smoke(&cli)?;
    }
    if cli.prepare_policy_manifest.is_none() && matches!(cli.mode, Mode::FabricOnly | Mode::HashOnChain) {
        return run_baseline(cli);
    }
    match cli.prover {
        ProverKind::Cpu => run(cli, ProverClient::builder().cpu().build()),
        ProverKind::Cuda => run_cuda(cli),
    }
}

fn validate_pacing_configuration(cli: &Cli) -> Result<()> {
    let horizon = cli.epoch_s.checked_mul(cli.epochs).and_then(|v| v.checked_mul(1000))
        .context("pacing horizon overflow")?;
    if cli.pacing_max_lag_ms.is_some_and(|limit| limit >= horizon)
        || (cli.prepare_policy_manifest.is_some() && !cli.local_smoke && !cli.e4_local_smoke
            && cli.pacing_max_lag_ms.is_none())
    {
        bail!("formal workload preparation requires a predeclared pacing limit within the horizon");
    }
    Ok(())
}

fn validate_local_smoke(cli: &Cli) -> Result<()> {
    if !matches!(cli.prover, ProverKind::Cpu)
        || (cli.np, cli.shipment, cli.epoch_s, cli.epochs, cli.seed) != (4, 16, 60, 1, 1)
    {
        bail!("local E3 smoke requires CPU, seed 1, np 4, shipment 16, one 60-second epoch");
    }
    let tasks = schedule(cli)?;
    let events: usize = tasks.iter().flatten().map(|task| task.events.len()).sum();
    let shipments = tasks.iter().flatten().filter(|task| task.shipment_end).count();
    if !(8..=16).contains(&events) || shipments != 1 {
        bail!("local E3 smoke requires one shipment of 8..16 actual generated events; got {events} events in {shipments} shipments");
    }
    let checkout = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors().nth(3).context("locate E3 Git checkout")?.canonicalize()?;
    let status = std::process::Command::new("git").args(["status", "--porcelain"])
        .current_dir(checkout).output().context("inspect source checkout")?;
    if !status.status.success() || !status.stdout.is_empty() {
        bail!("local E3 smoke requires a clean source checkout");
    }
    Ok(())
}

fn validate_e4_local_smoke(cli: &Cli) -> Result<()> {
    if !matches!(cli.prover, ProverKind::Cpu) || cli.mode != Mode::Proposed
        || cli.epochs != 4 || cli.shipment != 16 || cli.np > 8 || cli.epoch_s > 60
    {
        bail!("local E4 smoke requires CPU proposed, four epochs, shipment 16, np <= 8 and epoch <= 60 s");
    }
    let tasks = schedule(cli)?;
    for (index, epoch) in tasks.iter().enumerate() {
        let events: usize = epoch.iter().map(|task| task.events.len()).sum();
        let shipments = epoch.iter().filter(|task| task.shipment_end).count();
        if !(8..=16).contains(&events) || epoch.len() != 1 || shipments != 1 {
            bail!("local E4 epoch {index} requires one 8..16-event leaf/shipment; got {events} events, {} leaves and {shipments} shipments", epoch.len());
        }
    }
    let checkout = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors().nth(3).context("locate E4 Git checkout")?.canonicalize()?;
    let status = std::process::Command::new("git").args(["status", "--porcelain"])
        .current_dir(checkout).output().context("inspect source checkout")?;
    if !status.status.success() || !status.stdout.is_empty() {
        bail!("local E4 smoke requires a clean source checkout");
    }
    Ok(())
}

#[cfg(feature = "cuda")]
fn run_cuda(cli: Cli) -> Result<()> {
    sp1_e2e::cuda_runtime::with_cuda_runtime(|| run(cli, ProverClient::builder().cuda().build()))
}
#[cfg(not(feature = "cuda"))]
fn run_cuda(_: Cli) -> Result<()> {
    bail!("CUDA prover requires --features cuda")
}

fn run<P: Prover>(cli: Cli, client: P) -> Result<()> {
    let tasks = schedule(&cli)?;
    let all_events: Vec<_> = tasks.iter().flatten().flat_map(|task|task.events.clone()).collect();
    let registry = benchmark_registry(cli.seed,&all_events).map_err(|e|anyhow!(e))?;
    let workload_digest = bytes32_slice(&Sha256::digest(all_events.iter().flat_map(|w| w.event_bytes).collect::<Vec<_>>()));
    let fabric = FabricGateway::from_url(&cli.fabric_gateway)?;
    let anchor = HttpEndpoint::from_url(&cli.anchor_server)?;
    let leaf_key = setup_policy_prover(&client).map_err(|error| anyhow!(error))?;
    let epoch_key = setup_epoch_prover(&client).map_err(|error| anyhow!(error))?;
    if let Some(path)=&cli.prepare_policy_manifest {
        if path.exists() { bail!("policy manifest output exists"); }
        let mut workload = schedule_summary(&cli, &tasks)?;
        workload["pacingMaxLagMs"] = json!(cli.pacing_max_lag_ms);
        let value=json!({"protocolVersion":2,"sourceRevision":sp1_e2e::source_revision(),"syntheticFixture":true,"seed":cli.seed,
            "validationKind":if cli.e4_local_smoke {"e4-local-smoke"} else if cli.local_smoke {"local-smoke"} else {"formal"},
            "certificateRoot":bytes32(registry.root()),"polygonCommitment":bytes32(eudr_policy::polygon_commitment(&registry.polygon,registry.polygon_nonce)),
            "leafProgramVKey":leaf_key.verifying_key().bytes32(),"aggregateProgramVKey":epoch_key.verifying_key().bytes32(),
            "leafVKeyDigest":bytes32(leaf_key.verifying_key().hash_bytes()),"aggregateVKeyDigest":bytes32(epoch_key.verifying_key().hash_bytes()),
            "workloadDigest":workload_digest,"workloads":[workload],"credentialDepth":16,"nullifierDepth":256});
        std::fs::write(path,serde_json::to_vec_pretty(&value)?)?;return Ok(());
    }
    sp1_e2e::require_registry_configuration(&registry,&leaf_key.verifying_key().bytes32(),&epoch_key.verifying_key().bytes32(),leaf_key.verifying_key().hash_bytes(),epoch_key.verifying_key().hash_bytes()).map_err(|e|anyhow!(e))?;
    let mut nullifiers = SparseNullifierMap::default();
    let initial_root = bytes32(nullifiers.root());
    let vkey = epoch_key.verifying_key().bytes32();
    let reset = json!({
        "initialNullifierRoot": initial_root, "programVKey": vkey,
        "leafVKeyDigest": bytes32(leaf_key.verifying_key().hash_bytes()),
        "aggregateVKeyDigest": bytes32(epoch_key.verifying_key().hash_bytes()),
    });
    let reset_path = if cli.mode == Mode::VecroAdapted {
        "/e3/vecro/reset"
    } else {
        "/e3/reset"
    };
    let reset = if cli.mode == Mode::VecroAdapted {
        json!({"initialNullifierRoot": initial_root, "programVKey": leaf_key.verifying_key().bytes32()})
    } else {
        reset
    };
    let response = anchor.request("POST", reset_path, Some(&reset.to_string()))?;
    if response.status != 201 {
        bail!("Anvil E3 reset failed: {}", response.body);
    }
    let started = Instant::now();
    let deadline = cli
        .wall_time_s
        .map(|seconds| started + Duration::from_secs(seconds));
    let offered_events = tasks
        .iter()
        .flat_map(|epoch| epoch.iter())
        .map(|leaf| leaf.events.len())
        .sum::<usize>();
    let offered_shipments = tasks
        .iter()
        .flat_map(|epoch| epoch.iter())
        .filter(|leaf| leaf.shipment_end)
        .count();
    let stop = Arc::new(AtomicBool::new(false));
    let offer_trace = Arc::new(OfferTrace::default());
    let producer_trace = offer_trace.clone();
    let (sender, receiver) = mpsc::sync_channel(32);
    let producer_stop = stop.clone();
    let producer =
        thread::spawn(move || produce(tasks, fabric, sender, started, deadline, producer_stop, producer_trace, cli.local_smoke || cli.e4_local_smoke));

    let archive=std::env::var("EUDR_PRIVATE_ARCHIVE").ok().map(std::path::PathBuf::from);
    if let Some(path)=&archive { if !path.is_absolute() || path.starts_with(std::env::current_dir()?) || path.exists() {bail!("private archive must be a fresh absolute directory outside workspace");} std::fs::create_dir_all(path)?; }
    let mut archive_lots=Vec::new();
    let mut leaves: Vec<SP1ProofWithPublicValues> = Vec::new();
    let mut acknowledged: Vec<(Instant, usize)> = Vec::new();
    let mut shipment_ack = ShipmentAcknowledgements::default();
    let mut leaf_ms = Vec::new();
    let mut aggregate_ms = Vec::new();
    let mut audit_ms = Vec::new();
    let mut gas = Vec::new();
    let mut calldata = Vec::new();
    let mut transactions = Vec::new();
    let mut epoch_samples = Vec::new();
    let mut previous_events = 0_usize;
    let mut previous_shipments = 0_usize;
    let mut previous_leaves = 0_usize;
    let mut previous_audits = 0_usize;
    let mut committed_events = 0_usize;
    let mut committed_shipments = 0_usize;
    let mut pending_shipments = 0_usize;
    let mut epochs_completed = 0_u64;
    let mut reason = None;
    let mut saturated = false;

    for message in receiver.iter() {
        if deadline.is_some_and(|end| Instant::now() >= end) {
            saturated = true;
            stop.store(true, Ordering::Relaxed);
            break;
        }
        let step: Result<()> = match message {
            Message::Leaf(task) => (|| {
                let secret = benchmark_nullifier_key(cli.seed, task.lot_id);
                let index = nullifier_index(task.lot_id, secret);
                let input = policy_input_from_events(
                    task.epoch_id,
                    task.lot_id,
                    task.events,
                    nullifiers.root(),
                    secret,
                    nullifiers
                        .empty_path(index)
                        .map_err(|error| anyhow!("C5 path: {error:?}"))?,
                    &registry,benchmark_owner(cli.seed),benchmark_batch_nonce(cli.seed,task.lot_id),
                )
                .map_err(|error| anyhow!(error))?;
                if let Some(root)=&archive {
                    sp1_e2e::write_private_archive(&root.join(format!("lot-{}.bin",task.lot_id)),&input.encode().map_err(|e|anyhow!("input:{e:?}"))?).map_err(|e|anyhow!(e))?;
                    archive_lots.push(task.lot_id);
                }
                let expected = evaluate(&input).map_err(|error| anyhow!("policy: {error:?}"))?;
                let proof_started = Instant::now();
                let proof = if cli.mode == Mode::VecroAdapted {
                    prove_with(&client, &leaf_key, &input)
                } else {
                    prove_policy_compressed_with(&client, &leaf_key, &input)
                }
                .map_err(|error| anyhow!(error))?;
                leaf_ms.push(proof_started.elapsed().as_millis() as f64);
                nullifiers
                    .insert(index)
                    .map_err(|error| anyhow!("C5 insert: {error:?}"))?;
                if nullifiers.root() != expected.new_nullifier_root {
                    bail!("C5 map diverged");
                }
                let acknowledged_at = task
                    .acknowledged_at
                    .context("missing Fabric acknowledgement")?;
                let completed_shipment = shipment_ack.add(acknowledged_at, input.events.len(), task.shipment_end);
                if cli.mode == Mode::VecroAdapted {
                    let body = json!({
                        "programVKey": leaf_key.verifying_key().bytes32(),
                        "publicValues": bytes32_slice(proof.public_values.as_slice()),
                        "proof": bytes32_slice(&proof.bytes()),
                    });
                    let response =
                        anchor.request("POST", "/e3/vecro/mint", Some(&body.to_string()))?;
                    if response.status != 201 {
                        bail!("adapted token mint rejected: {}", response.body);
                    }
                    let receipt: Value = serde_json::from_str(&response.body)?;
                    if receipt["newNullifierRoot"].as_str()
                        != Some(bytes32(nullifiers.root()).as_str())
                    {
                        bail!("adapted token root disagrees with SP1 policy proof");
                    }
                    committed_events += input.events.len();
                    if let Some((last_ack, _)) = completed_shipment {
                        audit_ms.push(last_ack.elapsed().as_millis() as f64);
                        committed_shipments += 1;
                    }
                    gas.push(
                        receipt["gasUsed"]
                            .as_str()
                            .context("missing gasUsed")?
                            .parse::<f64>()?,
                    );
                    calldata.push(
                        receipt["calldataBytes"]
                            .as_u64()
                            .context("missing calldataBytes")? as f64,
                    );
                    transactions.push(receipt);
                } else {
                    if let Some(shipment) = completed_shipment {
                        pending_shipments += 1;
                        acknowledged.push(shipment);
                    }
                    leaves.push(proof);
                }
                Ok(())
            })(),
            Message::EpochEnd(epoch_id) => (|| {
                if shipment_ack.events != 0 {
                    bail!("epoch ended mid-shipment");
                }
                if cli.mode == Mode::VecroAdapted {
                    epochs_completed += 1;
                    return Ok(());
                }
                if leaves.is_empty() {
                    bail!("epoch has no provable leaves");
                }
                let old_root = leaves[0].public_values.as_slice()[32..64].to_vec();
                let proof_started = Instant::now();
                let (proof,mut public_paths) = sp1_e2e::aggregation_archive::prove_epoch_tree_with_archive(
                    &client,
                    &epoch_key,
                    &leaf_key,
                    std::mem::take(&mut leaves),
                )
                .map_err(|error| anyhow!(error))?;
                aggregate_ms.push(proof_started.elapsed().as_millis() as f64);
                let body = json!({
                    "epochId": epoch_id.to_string(), "oldNullifierRoot": bytes32_slice(&old_root),
                    "programVKey": vkey,
                    "publicValues": bytes32_slice(proof.public_values.as_slice()),
                    "proof": bytes32_slice(&proof.bytes()),
                });
                let response = anchor.request("POST", "/e3/anchor", Some(&body.to_string()))?;
                if response.status != 201 {
                    bail!("Anvil E3 anchor rejected: {}", response.body);
                }
                let receipt: Value = serde_json::from_str(&response.body)?;
                if receipt["newNullifierRoot"].as_str() != Some(bytes32(nullifiers.root()).as_str())
                {
                    bail!("Anvil epoch root disagrees with SP1 proof");
                }
                if let Some(root)=&archive {
                    if archive_lots.len()!=public_paths.len() {bail!("archive leaf cardinality mismatch");}
                    for (lot,path) in archive_lots.drain(..).zip(public_paths.iter_mut()) {
                        path["transactionHash"]=receipt["transactionHash"].clone();
                        sp1_e2e::write_private_archive(&root.join(format!("lot-{lot}-authentication.json")),&serde_json::to_vec_pretty(path)?).map_err(|e|anyhow!(e))?;
                    }
                }
                for (time, count) in acknowledged.drain(..) {
                    audit_ms.push(time.elapsed().as_millis() as f64);
                    committed_events += count;
                }
                committed_shipments += pending_shipments;
                pending_shipments = 0;
                gas.push(
                    receipt["gasUsed"]
                        .as_str()
                        .context("missing gasUsed")?
                        .parse::<f64>()?,
                );
                calldata.push(
                    receipt["calldataBytes"]
                        .as_u64()
                        .context("missing calldataBytes")? as f64,
                );
                let epoch_events = committed_events - previous_events;
                let epoch_shipments = committed_shipments - previous_shipments;
                let epoch_leaves = leaf_ms.len() - previous_leaves;
                if cli.e4_local_smoke && (epoch_events == 0 || epoch_shipments != 1 || epoch_leaves != 1
                    || receipt["eventCount"].as_str().and_then(|v| v.parse::<usize>().ok()) != Some(epoch_events)
                    || receipt["lotCount"].as_str().and_then(|v| v.parse::<usize>().ok()) != Some(epoch_leaves)) {
                    bail!("local E4 epoch proof accounting differs from mined receipt");
                }
                epoch_samples.push(json!({"epochId":epoch_id,"events":epoch_events,"shipments":epoch_shipments,"lots":epoch_leaves,
                    "leafProvingMs":leaf_ms[previous_leaves..].to_vec(),"aggregateProvingMs":aggregate_ms.last().copied(),
                    "auditLatencyMs":audit_ms[previous_audits..].to_vec(),"gasUsed":gas.last().copied(),
                    "calldataBytes":calldata.last().copied(),"transactionHash":receipt["transactionHash"]}));
                previous_events = committed_events;
                previous_shipments = committed_shipments;
                previous_leaves = leaf_ms.len();
                previous_audits = audit_ms.len();
                transactions.push(receipt);
                epochs_completed += 1;
                Ok(())
            })(),
        };
        if let Err(error) = step {
            reason = Some(error.to_string());
            stop.store(true, Ordering::Relaxed);
            break;
        }
    }
    stop.store(true, Ordering::Relaxed);
    drop(receiver);
    let producer_result = producer
        .join()
        .map_err(|_| anyhow!("Fabric producer panicked"))?;
    if let Err(error) = producer_result {
        reason.get_or_insert(error.to_string());
    }
    let elapsed_s = started.elapsed().as_secs_f64();
    saturated |= deadline.is_some_and(|end| Instant::now() >= end);
    let complete = reason.is_none()
        && !saturated
        && epochs_completed == cli.epochs
        && committed_events == offered_events
        && committed_shipments == offered_shipments;
    println!(
        "{}",
        json!({
            "mode": if cli.mode == Mode::VecroAdapted { "vecro-adapted" } else { "proposed" },
        "status": if complete { "ok" } else if reason.is_some() { "censored" } else if saturated { "saturated" } else { "censored" },
            "censor_reason": reason.or_else(|| if complete { None } else { Some("wall_time_or_incomplete_epoch".to_string()) }),
            "epochs_completed": epochs_completed,
            "queue_drained": complete,
            "elapsed_s": elapsed_s,
            "offered_events": offered_events,
            "offerTimingMs": offer_trace.snapshot(),
            "offered_shipments": offered_shipments,
            "committed_events": committed_events,
            "committed_shipments": committed_shipments,
            "leaf_samples": leaf_ms,
            "aggregate_samples": aggregate_ms,
            "audit_samples": audit_ms,
            "gas_samples": gas,
            "calldata_samples": calldata,
            "transactions": transactions,
            "epoch_samples": epoch_samples,
            "host": sp1_e2e::compute_host().map_err(|e|anyhow!(e))?,
        "protocolVersion": 2, "sourceRevision": sp1_e2e::source_revision(), "workload_digest": workload_digest,
        "validationKind":if cli.e4_local_smoke {"e4-local-smoke"} else if cli.local_smoke {"local-smoke"} else {"formal"},
        "pacing":if cli.local_smoke || cli.e4_local_smoke {"accelerated"} else {"poisson-paced"},
        "registryPair": {"certificateRoot": bytes32(registry.root()),"polygonCommitment": bytes32(eudr_policy::polygon_commitment(&registry.polygon,registry.polygon_nonce))},
        "registryManifestSHA256":std::env::var("POLICY_MANIFEST").ok().and_then(|p|std::fs::read(p).ok()).map(|b|hex::encode(Sha256::digest(b))),
        "verificationKind": "sp1-groth16", "syntheticFixture": true,
        "certificateRoot": bytes32(registry.root()),
        "polygonCommitment": bytes32(eudr_policy::polygon_commitment(&registry.polygon,registry.polygon_nonce)),
        "rng": "ChaCha20Rng seed from e2-bench workload",
        "fabricWorkers": FABRIC_WORKERS,
        "policyProgramVKey": leaf_key.verifying_key().bytes32(),
            "aggregateProgramVKey": vkey,
        })
    );
    Ok(())
}

fn run_baseline(cli: Cli) -> Result<()> {
    let fabric = FabricGateway::from_url(&cli.fabric_gateway)?;
    let anchor = if cli.mode == Mode::HashOnChain {
        let endpoint = HttpEndpoint::from_url(&cli.anchor_server)?;
        let response = endpoint.request("POST", "/e3/hash/reset", Some("{}"))?;
        if response.status != 201 {
            bail!("hash baseline reset failed: {}", response.body);
        }
        Some(endpoint)
    } else {
        None
    };
    let tasks = schedule(&cli)?;
    let workload_digest = bytes32_slice(&Sha256::digest(tasks.iter().flatten().flat_map(|t|t.events.iter()).flat_map(|w|w.event_bytes).collect::<Vec<_>>()));
    let offered_events = tasks
        .iter()
        .flat_map(|epoch| epoch.iter())
        .map(|leaf| leaf.events.len())
        .sum::<usize>();
    let offered_shipments = tasks
        .iter()
        .flat_map(|epoch| epoch.iter())
        .filter(|leaf| leaf.shipment_end)
        .count();
    let started = Instant::now();
    let deadline = cli
        .wall_time_s
        .map(|seconds| started + Duration::from_secs(seconds));
    let stop = Arc::new(AtomicBool::new(false));
    let offer_trace = Arc::new(OfferTrace::default());
    let producer_trace = offer_trace.clone();
    let (sender, receiver) = mpsc::sync_channel(32);
    let producer_stop = stop.clone();
    let producer =
        thread::spawn(move || produce(tasks, fabric, sender, started, deadline, producer_stop, producer_trace, cli.local_smoke));
    let mut digest = Sha256::new();
    let mut pending_events = 0_usize;
    let mut pending_since = None;
    let mut committed_events = 0_usize;
    let mut committed_shipments = 0_usize;
    let mut epochs_completed = 0_u64;
    let mut audit_ms = Vec::new();
    let mut gas = Vec::new();
    let mut calldata = Vec::new();
    let mut transactions = Vec::new();
    let mut reason = None;
    let mut saturated = false;
    for message in receiver.iter() {
        if deadline.is_some_and(|end| Instant::now() >= end) {
            saturated = true;
            stop.store(true, Ordering::Relaxed);
            break;
        }
        let step: Result<()> = match message {
            Message::Leaf(task) => (|| {
                if pending_events == 0 {
                    digest.update(b"EUDR:E3:SHIPMENT:V1");
                }
                for witness in &task.events {
                    digest.update(witness.event_bytes);
                }
                pending_events += task.events.len();
                let acknowledged = task.acknowledged_at.context("missing Fabric acknowledgement")?;
                pending_since = Some(pending_since.map_or(acknowledged, |latest: Instant| latest.max(acknowledged)));
                if task.shipment_end {
                    if let Some(endpoint) = &anchor {
                        let body = json!({"shipmentId": task.shipment_id.to_string(),
                            "digest": bytes32_slice(&digest.finalize_reset()), "eventCount": pending_events});
                        let response =
                            endpoint.request("POST", "/e3/hash/anchor", Some(&body.to_string()))?;
                        if response.status != 201 {
                            bail!("hash anchor rejected: {}", response.body);
                        }
                        let receipt: Value = serde_json::from_str(&response.body)?;
                        gas.push(
                            receipt["gasUsed"]
                                .as_str()
                                .context("missing gasUsed")?
                                .parse::<f64>()?,
                        );
                        calldata.push(
                            receipt["calldataBytes"]
                                .as_u64()
                                .context("missing calldataBytes")?
                                as f64,
                        );
                        transactions.push(receipt);
                    } else {
                        digest.reset();
                    }
                    audit_ms.push(pending_since.take().unwrap().elapsed().as_millis() as f64);
                    committed_events += pending_events;
                    committed_shipments += 1;
                    pending_events = 0;
                }
                Ok(())
            })(),
            Message::EpochEnd(_) => {
                if pending_events != 0 {
                    Err(anyhow!("epoch ended mid-shipment"))
                } else {
                    epochs_completed += 1;
                    Ok(())
                }
            }
        };
        if let Err(error) = step {
            reason = Some(error.to_string());
            stop.store(true, Ordering::Relaxed);
            break;
        }
    }
    stop.store(true, Ordering::Relaxed);
    drop(receiver);
    let producer_result = producer
        .join()
        .map_err(|_| anyhow!("Fabric producer panicked"))?;
    if let Err(error) = producer_result {
        reason.get_or_insert(error.to_string());
    }
    let elapsed_s = started.elapsed().as_secs_f64();
    saturated |= deadline.is_some_and(|end| Instant::now() >= end);
    let complete = reason.is_none()
        && !saturated
        && epochs_completed == cli.epochs
        && committed_events == offered_events
        && committed_shipments == offered_shipments;
    println!(
        "{}",
        json!({
            "mode": match cli.mode { Mode::FabricOnly => "fabric-only", Mode::HashOnChain => "hash-on-chain", _ => unreachable!() },
        "status": if complete { "ok" } else if reason.is_some() { "censored" } else if saturated { "saturated" } else { "censored" },
            "censor_reason": reason.or_else(|| if complete { None } else { Some("wall_time_or_incomplete_epoch".to_string()) }),
            "epochs_completed": epochs_completed, "queue_drained": complete,
            "elapsed_s": elapsed_s, "offered_events": offered_events, "committed_events": committed_events,
            "offerTimingMs": offer_trace.snapshot(),
            "offered_shipments": offered_shipments,
            "committed_shipments": committed_shipments,
            "leaf_samples": [], "aggregate_samples": [], "audit_samples": audit_ms,
            "gas_samples": gas, "calldata_samples": calldata, "transactions": transactions,
            "host": sp1_e2e::compute_host().map_err(|e|anyhow!(e))?,
            "protocolVersion": 2, "sourceRevision": sp1_e2e::source_revision(), "workload_digest": workload_digest,
            "validationKind":if cli.local_smoke {"local-smoke"} else {"formal"},
            "pacing":if cli.local_smoke {"accelerated"} else {"poisson-paced"},
            "registryManifestSHA256":std::env::var("POLICY_MANIFEST").ok().and_then(|p|std::fs::read(p).ok()).map(|b|hex::encode(Sha256::digest(b))),
            "verificationKind": if cli.mode==Mode::HashOnChain { "hash-on-chain" } else { "fabric-only" }, "syntheticFixture": true,
            "rng": "ChaCha20Rng seed from e2-bench workload",
            "fabricWorkers": FABRIC_WORKERS,
        })
    );
    Ok(())
}

fn wait_for_window(index:usize,released:&AtomicUsize,stop:&AtomicBool,deadline:Option<Instant>)->bool {
    while index>=released.load(Ordering::Relaxed)+64 {
        if stop.load(Ordering::Relaxed)||deadline.is_some_and(|end|Instant::now()>=end) {stop.store(true,Ordering::Relaxed);return false;}
        thread::sleep(Duration::from_millis(10));
    }
    true
}

fn produce(
    tasks: Vec<Vec<LeafTask>>,
    gateway: FabricGateway,
    sender: mpsc::SyncSender<Message>,
    started: Instant,
    deadline: Option<Instant>,
    stop: Arc<AtomicBool>,
    trace: Arc<OfferTrace>,
    accelerated: bool,
) -> Result<()> {
    let total = tasks.iter().map(Vec::len).sum::<usize>();
    let workers = FABRIC_WORKERS.min(total.max(1));
    let mut assignments: Vec<Vec<(usize, LeafTask)>> = (0..workers).map(|_| Vec::new()).collect();
    let mut epoch_ends = BTreeMap::new();
    let mut index = 0;
    for epoch in tasks {
        let epoch_id = epoch.first().context("empty epoch")?.epoch_id;
        for leaf in epoch {
            assignments[index % workers].push((index, leaf));
            index += 1;
        }
        epoch_ends.insert(index - 1, epoch_id);
    }

    let (result_sender, result_receiver) = mpsc::channel::<(usize, Result<LeafTask>)>();
    let released = Arc::new(AtomicUsize::new(0));
    let in_flight = Arc::new(PostPermits::new(MAX_IN_FLIGHT_POSTS));
    let handles = assignments
        .into_iter()
        .map(|assigned| {
            let gateway = gateway.clone();
            let result_sender = result_sender.clone();
            let stop = stop.clone();
            let released = released.clone();
            let trace = trace.clone();
            let in_flight = in_flight.clone();
            thread::spawn(move || {
                for (index, mut leaf) in assigned {
                    if !wait_for_window(index,&released,&stop,deadline) {return;}
                    // Open-loop arrivals: each event is offered at its due time and its commit-waiting
                    // post plus readback run concurrently, so commit latency does not delay later offers.
                    let leaf_failed = AtomicBool::new(false);
                    let result: Result<()> = thread::scope(|scope| {
                        let mut posts = Vec::with_capacity(leaf.events.len());
                        for (event_index, (event, due_ms)) in leaf.events.iter().zip(&leaf.due_ms).enumerate() {
                            if !accelerated {
                                let due = started + Duration::from_millis(*due_ms);
                                loop {
                                    if stop.load(Ordering::Relaxed)
                                        || deadline.is_some_and(|end| Instant::now() >= end)
                                    {
                                        stop.store(true,Ordering::Relaxed);
                                        break;
                                    }
                                    if leaf_failed.load(Ordering::Acquire) { break; }
                                    match due.checked_duration_since(Instant::now()) {
                                        Some(wait) => thread::sleep(wait.min(Duration::from_millis(100))),
                                        None => break,
                                    }
                                }
                            }
                            if stop.load(Ordering::Relaxed) || leaf_failed.load(Ordering::Acquire) { break; }
                            // The slot is taken before the offer is timestamped, so any wait for the
                            // in-flight cap is recorded as offer lag.
                            if !in_flight.acquire(&stop) { break; }
                            trace.record_now(index as u64, event_index as u64, *due_ms, started);
                            let (gateway, in_flight, leaf_failed) = (&gateway, &in_flight, &leaf_failed);
                            let bytes = event.event_bytes;
                            posts.push(scope.spawn(move || {
                                let result = gateway.post_event(&bytes)
                                    .and_then(|()| gateway.assert_event_was_committed(&bytes));
                                in_flight.release();
                                if result.is_err() { leaf_failed.store(true, Ordering::Release); }
                                result
                            }));
                        }
                        let mut first_error = None;
                        for post in posts {
                            let outcome = post.join().unwrap_or_else(|_| Err(anyhow!("Fabric post panicked")));
                            if let Err(error) = outcome { first_error.get_or_insert(error); }
                        }
                        first_error.map_or(Ok(()), Err)
                    });
                    if let Err(error) = result {
                        stop.store(true, Ordering::Relaxed);
                        let _ = result_sender.send((index, Err(error)));
                        return;
                    }
                    if stop.load(Ordering::Relaxed)
                        || deadline.is_some_and(|end| Instant::now() >= end)
                    {
                        stop.store(true,Ordering::Relaxed);
                        return;
                    }
                    leaf.acknowledged_at = Some(Instant::now());
                    if result_sender.send((index, Ok(leaf))).is_err() {
                        return;
                    }
                }
            })
        })
        .collect::<Vec<_>>();
    drop(result_sender);

    let mut ready = BTreeMap::new();
    let mut next = 0;
    let mut failure = None;
    for (index, result) in result_receiver {
        match result {
            Ok(leaf) => {
                ready.insert(index, leaf);
            }
            Err(error) => {
                failure = Some(error);
                stop.store(true, Ordering::Relaxed);
                break;
            }
        }
        while let Some(leaf) = ready.remove(&next) {
            if sender.send(Message::Leaf(leaf)).is_err() {
                stop.store(true, Ordering::Relaxed);
                break;
            }
            if let Some(epoch_id) = epoch_ends.get(&next) {
                if sender.send(Message::EpochEnd(*epoch_id)).is_err() {
                    stop.store(true, Ordering::Relaxed);
                    break;
                }
            }
            next += 1;
            released.store(next,Ordering::Relaxed);
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
    }
    stop.store(true, Ordering::Relaxed);
    for handle in handles {
        handle
            .join()
            .map_err(|_| anyhow!("Fabric worker panicked"))?;
    }
    if let Some(error) = failure {
        return Err(error);
    }
    if next < total && !deadline.is_some_and(|end| Instant::now() >= end) {
        bail!("Fabric producer stopped before all scheduled leaves were acknowledged");
    }
    Ok(())
}

fn schedule(cli: &Cli) -> Result<Vec<Vec<LeafTask>>> {
    let duration_min = cli.epoch_s as f64 * cli.epochs as f64 / 60.0;
    let arrivals = generate_poisson_event_stream(cli.seed, cli.np as f64 * 3.84, duration_min);
    let mut epochs = Vec::new();
    let mut event_number = 0_u64;
    let mut leaf_number = 0_u64;
    let mut shipment_number = 0_u64;
    for epoch_index in 0..cli.epochs {
        let start_ms = epoch_index * cli.epoch_s * 1000;
        let end_ms = start_ms + cli.epoch_s * 1000;
        let due: Vec<u64> = arrivals
            .iter()
            .filter(|event| start_ms <= event.ingest_at_ms && event.ingest_at_ms < end_ms)
            .map(|event| event.ingest_at_ms)
            .collect();
        if due.len() < 8 {
            bail!("epoch {epoch_index} has fewer than eight offered events");
        }
        let epoch_id = cli.seed * 1000 + epoch_index;
        let mut batches = Vec::new();
        let mut cursor = 0;
        for size in shipment_sizes(due.len(), cli.shipment) {
            let end = cursor + size;
            let shipment_id = cli.seed * 100_000 + shipment_number;
            let mut part = cursor;
            while part < end {
                let remaining = end - part;
                let leaf_end = part
                    + if remaining <= 64 {
                        remaining
                    } else {
                        64.min(remaining - 8)
                    };
                let count = leaf_end - part;
                if count < 8 {
                    bail!("shipment split produced a leaf smaller than eight events");
                }
                let lot_id = cli.seed * 100_000 + leaf_number;
                let first_event_id = cli.seed * 200_000 + event_number;
                let events =
                    benchmark_events_for_lot(cli.seed, epoch_id, lot_id, first_event_id, count)
                        .map_err(|error| anyhow!(error))?;
                batches.push(LeafTask {
                    epoch_id,
                    lot_id,
                    shipment_id,
                    shipment_end: leaf_end == end,
                    events,
                    due_ms: due[part..leaf_end].to_vec(),
                    acknowledged_at: None,
                });
                event_number += count as u64;
                leaf_number += 1;
                part = leaf_end;
            }
            cursor = end;
            shipment_number += 1;
        }
        epochs.push(batches);
    }
    Ok(epochs)
}

fn shipment_sizes(events: usize, shipment: usize) -> Vec<usize> {
    let mut sizes = vec![shipment; events / shipment];
    let tail = events % shipment;
    if tail >= 8 {
        sizes.push(tail);
    } else if tail > 0 {
        if let Some(last) = sizes.last_mut() {
            *last -= 8 - tail;
            sizes.push(8);
        }
    }
    sizes
}

fn bytes32(value: [u8; 32]) -> String {
    bytes32_slice(&value)
}
fn bytes32_slice(value: &[u8]) -> String {
    format!("0x{}", hex::encode(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cli(mode: Mode) -> Cli {
        Cli {
            np: 125,
            shipment: 128,
            epoch_s: 60,
            epochs: 1,
            seed: 17,
            wall_time_s: None,
            pacing_max_lag_ms: None,
            prepare_policy_manifest: None,
            inspect_schedule: false,
            local_smoke: false,
            e4_local_smoke: false,
            fabric_gateway: "http://127.0.0.1:8080".to_string(),
            anchor_server: "http://127.0.0.1:8546".to_string(),
            prover: ProverKind::Cpu,
            mode,
        }
    }

    #[test]
    fn paired_modes_share_arrivals_and_split_128_shipments() {
        let proposed = schedule(&test_cli(Mode::Proposed)).unwrap();
        let baseline = schedule(&test_cli(Mode::VecroAdapted)).unwrap();
        let first = &proposed[0];
        let second = &baseline[0];
        let arrivals = |leaves: &[LeafTask]| {
            leaves
                .iter()
                .flat_map(|leaf| leaf.due_ms.iter().copied())
                .collect::<Vec<_>>()
        };
        assert_eq!(arrivals(first), arrivals(second));
        assert_eq!(first[0].lot_id, second[0].lot_id);
        assert!(first
            .iter()
            .all(|leaf| (8..=64).contains(&leaf.events.len())));
        assert!(first.iter().any(|leaf| !leaf.shipment_end));
        assert_eq!(
            first.iter().filter(|leaf| leaf.shipment_end).count(),
            shipment_sizes(arrivals(first).len(), 128).len()
        );
    }

    #[test]
    fn shipment_tail_and_128_split_keep_leaf_bounds() {
        for size in [16, 32, 64, 128] {
            for total in size..size * 3 {
                let groups = shipment_sizes(total, size);
                assert_eq!(groups.iter().sum::<usize>(), total);
                assert!(groups.iter().all(|n| (8..=size).contains(n)));
            }
        }
    }
    #[test]
    fn stalled_ordered_window_stops_on_deadline() {
        let released=AtomicUsize::new(0);let stop=AtomicBool::new(false);let started=Instant::now();
        assert!(!wait_for_window(64,&released,&stop,Some(started+Duration::from_millis(15))));
        assert!(stop.load(Ordering::Relaxed));assert!(started.elapsed()<Duration::from_secs(1));
    }

    #[test]
    fn offer_trace_sorts_workers_by_schedule_identity() {
        let trace = OfferTrace::default();
        trace.record(1, 0, 200, 205);
        trace.record(0, 1, 100, 110);
        trace.record(0, 0, 50, 55);
        assert_eq!(trace.snapshot(), vec![[0, 0, 50, 55], [0, 1, 100, 110], [1, 0, 200, 205]]);
    }

    #[test]
    fn offer_timestamp_is_taken_after_trace_lock_wait() {
        let trace = Arc::new(OfferTrace::default());
        let held = trace.0.lock().unwrap();
        let start = Instant::now();
        let worker_trace = trace.clone();
        let worker = thread::spawn(move || worker_trace.record_now(0, 0, 0, start));
        thread::sleep(Duration::from_millis(30));
        drop(held);
        worker.join().unwrap();
        assert!(trace.snapshot()[0][3] >= 20);
    }

    #[test]
    fn schedule_hash_matches_cross_language_fixture() {
        let task = |due_ms| LeafTask { epoch_id: 0, lot_id: 0, shipment_id: 0,
            shipment_end: false, events: vec![], due_ms, acknowledged_at: None };
        let tasks = vec![vec![task(vec![10, 20]), task(vec![30])]];
        assert_eq!(schedule_fingerprint(&tasks).unwrap(),
            "cc2520974ee603d8b2d773804b22a0333e9f47886b30a80e0d4a64a74a34abec");
    }

    #[test]
    fn paced_gateway_simulation_matches_prepared_schedule() {
        let mut cli = test_cli(Mode::FabricOnly);
        cli.np = 125;
        cli.shipment = 16;
        cli.epoch_s = 3;
        cli.epochs = 1;
        cli.seed = 1;
        let tasks = schedule(&cli).unwrap();
        assert_eq!(tasks.iter().flatten().map(|task| task.events.len()).sum::<usize>(), 12);
        assert_eq!(schedule_fingerprint(&tasks).unwrap(),
            "84a60764cf296eee4565eb8bbfb50e8d6f1eb322addd8619b27eadecf6eb7063");
    }

    #[test]
    fn inspect_schedule_summarizes_the_same_prebuilt_workload() {
        let mut cli = test_cli(Mode::FabricOnly);
        cli.np = 125;
        cli.shipment = 16;
        cli.epoch_s = 3;
        cli.epochs = 1;
        cli.seed = 1;
        let tasks = schedule(&cli).unwrap();
        let summary = schedule_summary(&cli, &tasks).unwrap();
        assert_eq!(summary["offeredEvents"], 12);
        assert_eq!(summary["offeredShipments"], 1);
        assert_eq!(summary["perEpochEvents"], json!([12]));
        assert_eq!(summary["scheduleSha256"],
            "84a60764cf296eee4565eb8bbfb50e8d6f1eb322addd8619b27eadecf6eb7063");
    }

    #[test]
    fn formal_preparation_requires_bounded_pacing_limit() {
        let mut cli = test_cli(Mode::Proposed);
        cli.prepare_policy_manifest = Some("/tmp/example-policy.json".into());
        assert!(validate_pacing_configuration(&cli).is_err());
        cli.pacing_max_lag_ms = Some(cli.epochs * cli.epoch_s * 1000);
        assert!(validate_pacing_configuration(&cli).is_err());
        cli.pacing_max_lag_ms = Some(125);
        assert!(validate_pacing_configuration(&cli).is_ok());
    }

    #[test]
    fn split_shipment_uses_one_sample_from_last_acknowledgement() {
        let base = Instant::now();
        let mut shipment = ShipmentAcknowledgements::default();
        assert!(shipment.add(base + Duration::from_millis(20), 64, false).is_none());
        let (last_ack, count) = shipment.add(base + Duration::from_millis(10), 64, true).unwrap();
        assert_eq!(last_ack, base + Duration::from_millis(20));
        assert_eq!(count, 128);
        assert!(shipment.add(base, 8, false).is_none());
    }

}
