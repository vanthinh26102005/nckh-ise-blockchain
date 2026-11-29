use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, ValueEnum};
use e2_bench::{accumulate_lots, generate_poisson_event_stream};
use eudr_policy::{evaluate, nullifier_default_root, nullifier_index, SparseNullifierMap};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sp1_e2e::{
    benchmark_batch_nonce, benchmark_events_for_lot, benchmark_nullifier_key, benchmark_owner,
    benchmark_registry,
    http::{FabricGateway, HttpEndpoint, PostPermits},
    policy_input_from_events, prove_evm_fixture_with, setup_epoch_prover, setup_policy_prover,
    EventWitness,
};
use sp1_sdk::{
    blocking::{Prover, ProverClient},
    HashableKey, ProvingKey,
};
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File},
    io::Write,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[path = "e2_real_benchmark/queue.rs"]
mod queue;

#[derive(Parser, Debug)]
#[command(about = "Real E2 Fabric acknowledgement-to-Anvil receipt benchmark")]
struct Cli {
    #[arg(long, default_value_t = 480.0)]
    lambda_events_per_min: f64,
    #[arg(long, default_value_t = 60.0)]
    duration_min: f64,
    #[arg(long, default_value_t = 30)]
    seeds: u64,
    /// Do not wait for Poisson timestamps. This is only for a debugging pilot, never paper data.
    #[arg(long)]
    accelerated: bool,
    /// CPU-only local acceptance with one seed and a hard 8–16 canonical-event cap.
    #[arg(long)]
    local_smoke: bool,
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    fabric_gateway: String,
    #[arg(long, default_value = "http://127.0.0.1:8546")]
    anchor_server: String,
    #[arg(long, value_enum, default_value_t = ProverKind::Cpu)]
    prover: ProverKind,
    /// New absolute output path outside this Git checkout; existing evidence is never overwritten.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Prebuild deterministic workload policy roots and program keys; setup only, never prove or post.
    #[arg(long)]
    prepare_policy_manifest: Option<PathBuf>,
    /// Read-only compute-host hardware/topology evidence from scripts/e2_preflight.py.
    #[arg(long)]
    preflight: Option<PathBuf>,
    #[arg(long, default_value_t = 8)]
    queue_capacity: usize,
    /// Queue wait budget since Fabric readback; always try once when released.
    #[arg(long, default_value_t = 1.0)]
    queue_wait_timeout_sec: f64,
    /// Maximum permitted difference between scheduled and actual offer time, fixed before a formal run.
    #[arg(long)]
    pacing_max_lag_ms: Option<u64>,
    /// Prevents duplicate Fabric event IDs when re-running an interrupted experiment.
    #[arg(long)]
    run_id: Option<u64>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ProverKind {
    Cpu,
    Cuda,
}

struct ProducedLot {
    seed: u64,
    lot_id: u64,
    epoch_id: u64,
    events: Vec<EventWitness>,
    acknowledged_at: Instant,
    ready_at: Instant,
}

struct PlannedLot {
    lot_id: u64,
    ordinal: u64,
    epoch_id: u64,
    events: Vec<EventWitness>,
    ingest_at_ms: Vec<u64>,
}

#[derive(Default, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SeedCounters {
    scheduled_events: usize,
    scheduled_lots: usize,
    offered_events: usize,
    offered_lots: usize,
    committed_events: usize,
    committed_lots: usize,
    readback_events: usize,
    readback_lots: usize,
    queued_lots: usize,
    received_lots: usize,
    proved_lots: usize,
    proved_events: usize,
    anchored_lots: usize,
    anchored_events: usize,
    saturated_lots: usize,
    max_queue_depth: usize,
    producer_duration_sec: f64,
    last_offered_at_ms: Option<u64>,
    offered_timing_ms: Vec<[u64; 3]>,
    fabric_post_timing_ms: Vec<[u64; 4]>,
}

impl SeedCounters {
    fn record_offer(&mut self, ordinal: u64, scheduled_ms: u64, actual_ms: u64) {
        self.offered_events += 1;
        self.last_offered_at_ms = Some(self.last_offered_at_ms.unwrap_or(0).max(actual_ms));
        self.offered_timing_ms.push([ordinal, scheduled_ms, actual_ms]);
    }
}

// Any consumer exit, including evidence write failure, cancels producer pacing.
struct StopProducerOnDrop(Arc<AtomicBool>);
impl Drop for StopProducerOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

struct StopOnPanic(Arc<AtomicBool>);
impl Drop for StopOnPanic {
    fn drop(&mut self) {
        if thread::panicking() { self.0.store(true, Ordering::Release); }
    }
}

#[derive(Default)]
struct ProducerOutcome {
    failures: BTreeMap<u64, (&'static str, String)>,
    committed_lots: HashSet<u64>,
    failure: Option<String>,
}

fn lot_terminal_status(committed: bool, offered: bool) -> &'static str {
    if committed || offered { "failed" } else { "not_offered" }
}

struct AnchorClient(HttpEndpoint);

impl AnchorClient {
    fn from_url(url: &str) -> Result<Self> {
        Ok(Self(HttpEndpoint::from_url(url)?))
    }

    fn reset(&self, initial_root: [u8; 32], program_vkey: &str) -> Result<()> {
        let body = json!({
            "initialNullifierRoot": bytes32(initial_root),
            "programVKey": program_vkey,
        })
        .to_string();
        let response = self.0.request("POST", "/reset", Some(&body))?;
        if response.status != 201 {
            bail!("Anvil anchor reset failed: {}", response.body);
        }
        Ok(())
    }

    fn anchor(&self, epoch_id: u64, old_root: [u8; 32], fixture: &str) -> Result<Value> {
        let fixture: Value =
            serde_json::from_str(fixture).context("parse locally verified SP1 fixture")?;
        let program_vkey = fixture["vkey"]
            .as_str()
            .ok_or_else(|| anyhow!("SP1 fixture has no vkey"))?;
        let public_values = fixture["publicValues"]
            .as_str()
            .ok_or_else(|| anyhow!("SP1 fixture has no publicValues"))?;
        let proof = fixture["proof"]
            .as_str()
            .ok_or_else(|| anyhow!("SP1 fixture has no proof"))?;
        let body = json!({
            "epochId": epoch_id.to_string(),
            "oldNullifierRoot": bytes32(old_root),
            "programVKey": program_vkey,
            "publicValues": public_values,
            "proof": proof,
        })
        .to_string();
        let response = self.0.request("POST", "/anchor", Some(&body))?;
        if response.status != 201 {
            bail!(
                "Anvil rejected the locally verified SP1 proof: {}",
                response.body
            );
        }
        serde_json::from_str(&response.body).context("parse Anvil anchor receipt")
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    validate_cli(&cli)?;
    match cli.prover {
        ProverKind::Cpu => run(&cli, ProverClient::builder().cpu().build()),
        ProverKind::Cuda => run_cuda(&cli),
    }
}

#[cfg(feature = "cuda")]
fn run_cuda(cli: &Cli) -> Result<()> {
    sp1_e2e::cuda_runtime::with_cuda_runtime(|| run(cli, ProverClient::builder().cuda().build()))
}

#[cfg(not(feature = "cuda"))]
fn run_cuda(_: &Cli) -> Result<()> {
    bail!(
        "CUDA prover is not compiled; rebuild with --features cuda inside the Slurm GPU allocation"
    )
}

fn run<P: Prover>(cli: &Cli, prover: P) -> Result<()> {
    if let Some(path) = &cli.prepare_policy_manifest {
        return prepare_policy_manifest(cli, &prover, path);
    }
    let raw_manifest = std::env::var("POLICY_MANIFEST")
        .context("POLICY_MANIFEST must name the trusted prebuilt policy manifest")
        .and_then(|path| fs::read(path).context("read trusted policy manifest"));
    let manifest_hint = raw_manifest
        .as_ref()
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok());
    let run_id = cli
        .run_id
        .or_else(|| {
            manifest_hint
                .as_ref()
                .and_then(|manifest| manifest["runId"].as_u64())
        })
        .unwrap_or_else(default_run_id);
    let output_path = cli
        .out
        .as_ref()
        .ok_or_else(|| anyhow!("--out is required for runtime"))?;
    let mut output = create_output(output_path)?;
    let (revision, dirty) = source_revision();
    let preflight_raw = cli
        .preflight
        .as_ref()
        .map(|path| fs::read(path).context("read E2 preflight"));
    let preflight = preflight_raw
        .as_ref()
        .and_then(|result| result.as_ref().ok())
        .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok());
    let compute_host = sp1_e2e::compute_host().map_err(|e|anyhow!(e))?;
    write_json_line(
        &mut output,
        &json!({
            "kind":"run", "protocolVersion":2, "policyVersion":2, "runId":run_id,
            "validationKind":if cli.local_smoke {"local-smoke"} else {"formal"},
            "sourceRevision":revision, "sourceDirty":dirty,
            "computeHost":compute_host,"sp1SdkVersion":sp1_sdk_version(),"preflight":preflight,
            "preflightFileSHA256":preflight_raw.as_ref().and_then(|result|result.as_ref().ok()).map(|bytes|hex::encode(Sha256::digest(bytes))),
            "preflightRecordSHA256":preflight.as_ref().and_then(|value|serde_json::to_vec(value).ok()).map(|bytes|hex::encode(Sha256::digest(bytes))),
            "registry_manifest_sha256":raw_manifest.as_ref().ok().map(|bytes|hex::encode(Sha256::digest(bytes))),
            "acceptedPolicies":manifest_hint.as_ref().map(|manifest|manifest["acceptedPolicies"].clone()),
            "lotIdentityDomain":"run_id * 1000000000 + seed * 1000000 + lot ordinal; fresh workload domains",
            "mode":if cli.accelerated {"accelerated-pilot"} else {"poisson-paced"},
            "producerMode":"event-concurrent-v2",
            "fabricPostTimingMsSchema":["lotOrdinal","eventIndex","durationMs","success01"],
            "pacingMaxLagMs":cli.pacing_max_lag_ms,
            "prover":format!("{:?}",cli.prover).to_lowercase(),
            "lambdaEventsPerMin":cli.lambda_events_per_min, "durationMin":cli.duration_min, "seeds":cli.seeds,
            "queueCapacity":cli.queue_capacity,"queueWaitTimeoutSec":cli.queue_wait_timeout_sec,
            "queuePolicy":"bounded; record and drop saturated acknowledged lots, continue offered stream",
            "setupExcludedFromProofTiming":true,"registryBuiltBeforeProducer":true,
            "metric":"last Fabric commit acknowledgement to Anvil transaction receipt",
        }),
    )?;
    let setup = (|| -> Result<_> {
        if dirty {
            bail!("E2 requires a clean source checkout before Fabric events are posted");
        }
        if matches!(cli.prover, ProverKind::Cuda) && preflight.is_none() {
            bail!("CUDA E2 requires --preflight read-only hardware/topology evidence");
        }
        if let Some(configured) = &preflight {
            validate_preflight(configured, &revision, &compute_host, cli)?;
        }
        if preflight_raw.as_ref().is_some_and(|result| result.is_err())
            || (preflight_raw.is_some() && preflight.is_none())
        {
            bail!("E2 preflight is unreadable or invalid JSON");
        }
        let manifest: Value = serde_json::from_slice(
            raw_manifest
                .as_ref()
                .map_err(|error| anyhow!(error.to_string()))?,
        )?;
        let key = setup_policy_prover(&prover).map_err(|error| anyhow!(error))?;
        validate_policy_manifest(
            &manifest,
            &key.verifying_key().bytes32().to_string(),
            run_id,
            &revision,
            if cli.local_smoke { "local-smoke" } else { "formal" },
        )?;
        if manifest["lambdaEventsPerMin"].as_f64() != Some(cli.lambda_events_per_min)
            || manifest["durationMin"].as_f64() != Some(cli.duration_min)
            || manifest["seeds"].as_u64() != Some(cli.seeds)
            || manifest["pacingMaxLagMs"].as_u64() != cli.pacing_max_lag_ms
            || manifest["producerMode"].as_str() != Some("event-concurrent-v2")
        {
            bail!("runtime workload differs from trusted manifest preparation");
        }
        Ok((
            FabricGateway::from_url(&cli.fabric_gateway)?,
            AnchorClient::from_url(&cli.anchor_server)?,
            key,
            manifest,
        ))
    })();
    let (fabric, anchor, proving_key, trusted_manifest) = match setup {
        Ok(value) => value,
        Err(error) => {
            for seed in 1..=cli.seeds {
                write_seed_terminal(
                    &mut output,
                    run_id,
                    seed,
                    &SeedCounters::default(),
                    "failed",
                    Some(&error.to_string()),
                    0.0,
                )?;
            }
            write_json_line(
                &mut output,
                &json!({"kind":"summary","runId":run_id,"status":"failed","failureStage":"setup","error":error.to_string()}),
            )?;
            return Err(error);
        }
    };
    let program_vkey = proving_key.verifying_key().bytes32().to_string();
    write_json_line(
        &mut output,
        &json!({"kind":"setup","runId":run_id,"policyProgramVKey":program_vkey}),
    )?;
    let mut latencies = Vec::new();
    let mut incomplete_seeds = 0;
    for seed in 1..=cli.seeds {
        let seed_started = Instant::now();
        let schedules = lot_schedules(seed, cli.lambda_events_per_min, cli.duration_min);
        let schedule_hash = schedule_fingerprint(&schedules)?;
        let last_scheduled_at_ms = schedules
            .last()
            .and_then(|lot| lot.ingest_at_ms.last())
            .copied()
            .unwrap_or(0);
        let schedule_info: Vec<_> = schedules
            .iter()
            .map(|lot| (lot.lot_id, lot.ingest_at_ms.len()))
            .collect();
        let mut counters = SeedCounters {
            scheduled_events: schedules.iter().map(|lot| lot.ingest_at_ms.len()).sum(),
            scheduled_lots: schedules.len(),
            ..Default::default()
        };
        write_json_line(
            &mut output,
            &json!({"kind":"seed_plan","runId":run_id,"seed":seed,
            "scheduledEvents":counters.scheduled_events,"scheduledLots":counters.scheduled_lots,
            "scheduleSha256":schedule_hash,"lastScheduledAtMs":last_scheduled_at_ms}),
        )?;
        let planned = prepare_lots(schedules, seed, run_id);
        let planned = match planned {
            Ok(planned) => planned,
            Err(error) => {
                incomplete_seeds += 1;
                for (ordinal, event_count) in &schedule_info {
                    write_json_line(
                        &mut output,
                        &json!({"kind":"lot","runId":run_id,"seed":seed,
                        "lotId":global_lot_id(run_id,seed,*ordinal).ok(),"eventCount":event_count,
                        "status":"not_offered","failureStage":"planning","error":error.to_string()}),
                    )?;
                }
                write_seed_terminal(
                    &mut output,
                    run_id,
                    seed,
                    &counters,
                    "failed",
                    Some(&error.to_string()),
                    seed_started.elapsed().as_secs_f64(),
                )?;
                continue;
            }
        };
        let lot_info: Vec<_> = planned
            .iter()
            .map(|lot| (lot.lot_id, lot.epoch_id, lot.events.len()))
            .collect();
        let all_events: Vec<_> = planned
            .iter()
            .flat_map(|lot| lot.events.iter().cloned())
            .collect();
        // Issuer fixture creation is outside the measured producer/prover pipeline.
        let setup_seed = (|| -> Result<_> {
            let registry = benchmark_registry(seed, &all_events).map_err(|error| anyhow!(error))?;
            require_trusted_pair(&trusted_manifest, &registry)?;
            let configured = trusted_manifest["workloadSeeds"]
                .as_array()
                .and_then(|seeds| seeds.iter().find(|row| row["seed"].as_u64() == Some(seed)))
                .ok_or_else(|| anyhow!("trusted manifest omits this planned workload seed"))?;
            if configured["scheduledEvents"].as_u64() != Some(counters.scheduled_events as u64)
                || configured["scheduledLots"].as_u64() != Some(counters.scheduled_lots as u64)
                || configured["scheduleSha256"].as_str() != Some(schedule_hash.as_str())
            {
                bail!("runtime schedule differs from trusted prebuilt workload; no Fabric events posted");
            }
            anchor.reset(nullifier_default_root(), &program_vkey)?;
            Ok(registry)
        })();
        drop(all_events);
        let registry = match setup_seed {
            Ok(registry) => registry,
            Err(error) => {
                incomplete_seeds += 1;
                for (lot_id, epoch_id, event_count) in &lot_info {
                    write_json_line(
                        &mut output,
                        &json!({"kind":"lot","runId":run_id,"seed":seed,"lotId":lot_id,
                        "epochId":epoch_id,"eventCount":event_count,"status":"not_offered","failureStage":"seed_setup","error":error.to_string()}),
                    )?;
                }
                write_seed_terminal(
                    &mut output,
                    run_id,
                    seed,
                    &counters,
                    "failed",
                    Some(&error.to_string()),
                    seed_started.elapsed().as_secs_f64(),
                )?;
                continue;
            }
        };
        write_json_line(
            &mut output,
            &json!({"kind":"registry","runId":run_id,"seed":seed,"certificateRoot":bytes32(registry.root()),
                "polygonCommitment":bytes32(eudr_policy::polygon_commitment(&registry.polygon,registry.polygon_nonce))}),
        )?;
        let shared = Arc::new(Mutex::new(counters.clone()));
        let stop = Arc::new(AtomicBool::new(false));
        let _stop_on_exit = StopProducerOnDrop(Arc::clone(&stop));
        let (sender, receiver) = mpsc::sync_channel(cli.queue_capacity);
        let producer = spawn_fabric_producer(
            fabric.clone(),
            sender,
            planned,
            seed,
            cli.accelerated,
            Duration::from_secs_f64(cli.queue_wait_timeout_sec),
            Arc::clone(&stop),
            Arc::clone(&shared),
            cli.queue_capacity,
        );
        let mut nullifiers = SparseNullifierMap::default();
        let mut recorded = HashSet::new();
        let mut failure = None;
        for lot in receiver.iter() {
            shared.lock().unwrap().received_lots += 1;
            let event_count = lot.events.len();
            let mut stage = "witness";
            let processed = (|| -> Result<Value> {
                let key = benchmark_nullifier_key(lot.seed, lot.lot_id);
                let index = nullifier_index(lot.lot_id, key);
                let old_root = nullifiers.root();
                let input = policy_input_from_events(
                    lot.epoch_id,
                    lot.lot_id,
                    lot.events,
                    old_root,
                    key,
                    nullifiers
                        .empty_path(index)
                        .map_err(|error| anyhow!("construct C5 witness: {error:?}"))?,
                    &registry,
                    benchmark_owner(seed),
                    benchmark_batch_nonce(seed, lot.lot_id),
                )
                .map_err(|error| anyhow!(error))?;
                let expected = evaluate(&input)
                    .map_err(|error| anyhow!("host policy pre-check: {error:?}"))?;
                stage = "prove";
                let proof_started = Instant::now();
                let fixture = prove_evm_fixture_with(&prover, &proving_key, &input)
                    .map_err(|error| anyhow!(error))?;
                let proof_bytes = fixture_proof_bytes(&fixture)?;
                let proof_ms = proof_started.elapsed().as_millis();
                {
                    let mut stats = shared.lock().unwrap();
                    stats.proved_lots += 1;
                    stats.proved_events += event_count;
                }
                stage = "anchor";
                let anchor_started = Instant::now();
                let receipt = anchor.anchor(lot.epoch_id, old_root, &fixture)?;
                let anchor_ms = anchor_started.elapsed().as_millis();
                if receipt["protocolVersion"].as_u64() != Some(2)
                    || receipt["verificationKind"].as_str() != Some("sp1-groth16")
                    || receipt["status"].as_u64() != Some(1)
                    || receipt["policyValid"].as_bool() != Some(true)
                    || receipt["certificateRoot"].as_str()
                        != Some(bytes32(expected.certificate_root).as_str())
                    || receipt["polygonCommitment"].as_str()
                        != Some(bytes32(expected.polygon_commitment).as_str())
                {
                    bail!("Anvil receipt is missing matching policy-v2 verification metadata");
                }
                if receipt["newNullifierRoot"].as_str()
                    != Some(bytes32(expected.new_nullifier_root).as_str())
                {
                    bail!("Anvil applied a root different from the locally verified proof");
                }
                let transaction_hash = receipt["transactionHash"]
                    .as_str()
                    .ok_or_else(|| anyhow!("Anvil receipt lacks transaction hash"))?;
                if transaction_hash.len() != 66
                    || !transaction_hash.starts_with("0x")
                    || !transaction_hash[2..].bytes().all(|b| b.is_ascii_hexdigit())
                {
                    bail!("Anvil receipt has invalid transaction hash");
                }
                let gas_used = receipt["gasUsed"]
                    .as_str()
                    .filter(|gas| !gas.is_empty() && gas.bytes().all(|b| b.is_ascii_digit()))
                    .ok_or_else(|| anyhow!("Anvil receipt lacks numeric gas usage"))?;
                nullifiers
                    .insert(index)
                    .map_err(|error| anyhow!("apply C5 transition: {error:?}"))?;
                if nullifiers.root() != expected.new_nullifier_root {
                    bail!("host nullifier map diverged from proved transition");
                }
                let latency = lot.acknowledged_at.elapsed().as_millis();
                {
                    let mut stats = shared.lock().unwrap();
                    stats.anchored_lots += 1;
                    stats.anchored_events += event_count;
                }
                latencies.push(latency as f64);
                Ok(
                    json!({"kind":"lot","runId":run_id,"seed":seed,"lotId":lot.lot_id,"epochId":lot.epoch_id,
                    "eventCount":event_count,"proofMs":proof_ms,"anvilAnchorMs":anchor_ms,
                    "fabricAcknowledgementToReceiptMs":latency,"proofBytes":proof_bytes,
                    "gasUsed":gas_used,"transactionHash":transaction_hash,"status":"ok",
                    "fabricReadback":true,
                    "protocolVersion":2,"verificationKind":"sp1-groth16","certificateRoot":receipt["certificateRoot"],
                    "polygonCommitment":receipt["polygonCommitment"],"policyValid":true,
                    "receipt":receipt}),
                )
            })();
            recorded.insert(lot.lot_id);
            match processed {
                Ok(row) => write_json_line(&mut output, &row)?,
                Err(error) => {
                    write_json_line(
                        &mut output,
                        &json!({"kind":"lot","runId":run_id,"seed":seed,"lotId":lot.lot_id,
                        "epochId":lot.epoch_id,"eventCount":event_count,"status":"failed","failureStage":stage,"error":error.to_string()}),
                    )?;
                    failure = Some(error.to_string());
                    stop.store(true, Ordering::Release);
                    break;
                }
            }
        }
        // Receiver stays alive until producer has observed stop. Sending is nonblocking.
        stop.store(true, Ordering::Release);
        let outcome = match producer.join() {
            Ok(outcome) => outcome,
            Err(_) => ProducerOutcome {
                failure: Some("Fabric producer panicked".into()),
                ..Default::default()
            },
        };
        counters = shared.lock().unwrap().clone();
        if failure.is_none() {
            failure = outcome.failure.clone();
        }
        let offered_lots: HashSet<u64> = counters.offered_timing_ms.iter()
            .map(|row| global_lot_id(run_id, seed, row[0]))
            .collect::<Result<_>>()?;
        for (lot_id, epoch_id, event_count) in &lot_info {
            if recorded.contains(lot_id) {
                continue;
            }
            let (stage, error) = outcome.failures.get(lot_id).cloned().unwrap_or_else(|| {
                if outcome.committed_lots.contains(lot_id) {
                    (
                        "consumer_stopped",
                        "acknowledged lot was not completed".into(),
                    )
                } else {
                    (
                        "producer_stopped",
                        "scheduled lot was not fully committed".into(),
                    )
                }
            });
            write_json_line(
                &mut output,
                &json!({"kind":"lot","runId":run_id,"seed":seed,"lotId":lot_id,
                "epochId":epoch_id,"eventCount":event_count,
                "status":lot_terminal_status(outcome.committed_lots.contains(lot_id), offered_lots.contains(lot_id)),
                "failureStage":stage,"error":error}),
            )?;
        }
        let complete = counters.scheduled_lots > 0
            && counters.anchored_lots == counters.scheduled_lots
            && counters.offered_events == counters.scheduled_events
            && counters.saturated_lots == 0
            && failure.is_none();
        if !complete {
            incomplete_seeds += 1;
        }
        write_seed_terminal(
            &mut output,
            run_id,
            seed,
            &counters,
            if complete {
                "complete"
            } else if failure.is_some() {
                "failed"
            } else {
                "partial"
            },
            failure.as_deref(),
            seed_started.elapsed().as_secs_f64(),
        )?;
    }
    write_json_line(
        &mut output,
        &json!({"kind":"summary","runId":run_id,"status":if incomplete_seeds==0{"complete"}else{"partial"},
        "incompleteSeeds":incomplete_seeds,"lots":latencies.len(),"latenciesConditionedOnAnchoredLots":true,
        "medianMs":percentile(&latencies,50.0),"iqrMs":[percentile(&latencies,25.0),percentile(&latencies,75.0)],
        "p95Ms":percentile(&latencies,95.0),"p99Ms":percentile(&latencies,99.0)}),
    )?;
    if incomplete_seeds > 0 {
        bail!(
            "{incomplete_seeds} seeds incomplete; terminal records retained in {}",
            output_path.display()
        );
    }
    Ok(())
}

fn prepare_lots(schedules: Vec<LotSchedule>, seed: u64, run_id: u64) -> Result<Vec<PlannedLot>> {
    let mut next = global_lot_id(run_id, seed, 0)?;
    if schedules
        .iter()
        .map(|lot| lot.ingest_at_ms.len())
        .sum::<usize>()
        >= 1_000_000
    {
        bail!("per-seed event namespace is exhausted; reduce workload");
    }
    let mut plans = Vec::with_capacity(schedules.len());
    for schedule in schedules {
        let lot_id = global_lot_id(run_id, seed, schedule.lot_id)?;
        let epoch_id = lot_id;
        let events =
            benchmark_events_for_lot(seed, epoch_id, lot_id, next, schedule.ingest_at_ms.len())
                .map_err(|error| anyhow!(error))?;
        next = next
            .checked_add(events.len() as u64)
            .ok_or_else(|| anyhow!("event ID overflow"))?;
        plans.push(PlannedLot {
            lot_id,
            ordinal: schedule.lot_id,
            epoch_id,
            events,
            ingest_at_ms: schedule.ingest_at_ms,
        });
    }
    Ok(plans)
}

/// Global cap on concurrent commit-waiting Fabric posts (paced 480 events/min needs about 16).
const MAX_IN_FLIGHT_POSTS: usize = 64;

fn spawn_fabric_producer(
    fabric: FabricGateway,
    sender: mpsc::SyncSender<ProducedLot>,
    plans: Vec<PlannedLot>,
    seed: u64,
    accelerated: bool,
    queue_timeout: Duration,
    stop: Arc<AtomicBool>,
    counters: Arc<Mutex<SeedCounters>>,
    queue_capacity: usize,
) -> thread::JoinHandle<ProducerOutcome> {
    thread::spawn(move || {
        const WORKERS: usize = 32;
        let started = Instant::now();
        let in_flight = Arc::new(PostPermits::new(MAX_IN_FLIGHT_POSTS));
        let mut outcome = ProducerOutcome::default();
        let worker_count = WORKERS.min(plans.len().max(1));
        let mut assignments: Vec<Vec<(usize, PlannedLot)>> = (0..worker_count).map(|_| Vec::new()).collect();
        for (index, plan) in plans.into_iter().enumerate() {
            assignments[index % worker_count].push((index, plan));
        }
        let (results, completed) = mpsc::channel();
        let released = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for assigned in assignments {
            let fabric = fabric.clone();
            let results = results.clone();
            let stop = Arc::clone(&stop);
            let counters = Arc::clone(&counters);
            let released = Arc::clone(&released);
            let in_flight = Arc::clone(&in_flight);
            handles.push(thread::spawn(move || {
                let _stop_on_panic = StopOnPanic(Arc::clone(&stop));
                for (index, mut plan) in assigned {
                    while index >= released.load(Ordering::Acquire).saturating_add(WORKERS) {
                        if stop.load(Ordering::Acquire) { return; }
                        thread::sleep(Duration::from_millis(1));
                    }
                    if stop.load(Ordering::Acquire) { return; }
                    let mut committed = false;
                    let result = (|| -> std::result::Result<ProducedLot, (&'static str, String)> {
                        // Open-loop arrivals: each event is offered at its own scheduled time and its
                        // commit-waiting post runs concurrently, so Fabric commit latency never delays
                        // the offer of a later event of the same lot.
                        let lot_failed = AtomicBool::new(false);
                        let posted = thread::scope(|scope| {
                            let mut posts = Vec::with_capacity(plan.events.len());
                            for (event_index, (event, due_ms)) in plan.events.iter().zip(&plan.ingest_at_ms).enumerate() {
                                if !accelerated {
                                    let due = started + Duration::from_millis(*due_ms);
                                    while let Some(wait) = due.checked_duration_since(Instant::now()) {
                                        if stop.load(Ordering::Acquire) || lot_failed.load(Ordering::Acquire) { break; }
                                        thread::sleep(wait.min(Duration::from_millis(50)));
                                    }
                                }
                                if stop.load(Ordering::Acquire) { return Err(("producer_stopped", "producer stopped".to_string())); }
                                if lot_failed.load(Ordering::Acquire) { break; }
                                // A post slot is taken before the offer is timestamped, so any wait
                                // for the global in-flight cap is recorded as offer lag.
                                if !in_flight.acquire(&stop) { return Err(("producer_stopped", "producer stopped".to_string())); }
                                {
                                    let mut stats = counters.lock().unwrap();
                                    if event_index == 0 { stats.offered_lots += 1; }
                                    stats.record_offer(plan.ordinal, *due_ms,
                                        started.elapsed().as_millis().try_into().unwrap_or(u64::MAX));
                                }
                                let (fabric, counters, lot_failed, ordinal, in_flight) =
                                    (&fabric, &counters, &lot_failed, plan.ordinal, &in_flight);
                                let bytes = event.event_bytes;
                                posts.push(scope.spawn(move || {
                                    let post_started = Instant::now();
                                    let result = fabric.post_event(&bytes);
                                    in_flight.release();
                                    let post_ms = post_started.elapsed().as_millis().try_into().unwrap_or(u64::MAX);
                                    {
                                        let mut stats = counters.lock().unwrap();
                                        stats.fabric_post_timing_ms.push([ordinal, event_index as u64, post_ms, u64::from(result.is_ok())]);
                                        if result.is_ok() { stats.committed_events += 1; }
                                    }
                                    if result.is_err() { lot_failed.store(true, Ordering::Release); }
                                    result.map_err(|e| e.to_string())
                                }));
                            }
                            let mut first_error = None;
                            for post in posts {
                                let outcome = post.join().unwrap_or_else(|_| Err("Fabric post panicked".to_string()));
                                if let Err(error) = outcome { first_error.get_or_insert(error); }
                            }
                            match first_error { Some(error) => Err(("fabric", error)), None => Ok(()) }
                        });
                        posted?;
                        counters.lock().unwrap().committed_lots += 1;
                        committed = true;
                        let acknowledged_at = Instant::now();
                        for event in &mut plan.events {
                            event.event_bytes = fabric.read_committed_event(&event.event_bytes)
                                .map_err(|e| ("fabric_readback", e.to_string()))?;
                            counters.lock().unwrap().readback_events += 1;
                        }
                        counters.lock().unwrap().readback_lots += 1;
                        Ok(ProducedLot { seed, lot_id: plan.lot_id, epoch_id: plan.epoch_id,
                            events: plan.events, acknowledged_at, ready_at: Instant::now() })
                    })();
                    let failed = result.is_err();
                    if results.send((index, plan.lot_id, committed, result)).is_err() { return; }
                    if failed { stop.store(true, Ordering::Release); return; }
                }
            }));
        }
        drop(results);
        let mut next = 0usize;
        let mut ready = BTreeMap::new();
        for (index, lot_id, committed, result) in completed {
            if committed { outcome.committed_lots.insert(lot_id); }
            match result {
                Ok(lot) => { ready.insert(index, lot); }
                Err((stage, error)) => {
                    outcome.failures.insert(lot_id, (stage, error.clone()));
                    if outcome.failure.is_none() { outcome.failure = Some(error); }
                    stop.store(true, Ordering::Release);
                }
            }
            if outcome.failure.is_none() {
                while let Some(lot) = ready.remove(&next) {
                    let waited = lot.ready_at.elapsed();
                    let result = queue::send_before_deadline(
                        &sender, lot, &stop, queue_timeout.saturating_sub(waited));
                    match result {
                        Ok(()) => {
                            let mut stats = counters.lock().unwrap();
                            stats.queued_lots += 1;
                            let depth = stats.queued_lots.saturating_sub(stats.received_lots).min(queue_capacity);
                            stats.max_queue_depth = stats.max_queue_depth.max(depth);
                        }
                        Err((lot, queue::SendFailure::Saturated)) => {
                            let mut stats = counters.lock().unwrap();
                            stats.saturated_lots += 1;
                            stats.max_queue_depth = queue_capacity;
                            outcome.failures.insert(lot.lot_id, ("queue_saturated", "bounded queue deadline expired".into()));
                        }
                        Err((lot, reason)) => {
                            outcome.failures.insert(lot.lot_id, ("queue_stopped", format!("consumer stopped: {reason:?}")));
                            stop.store(true, Ordering::Release);
                            outcome.failure = Some("consumer stopped".into());
                            break;
                        }
                    }
                    next += 1;
                    released.store(next, Ordering::Release);
                }
            }
        }
        for handle in handles {
            if handle.join().is_err() && outcome.failure.is_none() {
                outcome.failure = Some("Fabric worker panicked".into());
            }
        }
        let mut stats = counters.lock().unwrap();
        stats.producer_duration_sec = started.elapsed().as_secs_f64();
        stats.offered_timing_ms.sort_unstable();
        stats.fabric_post_timing_ms.sort_unstable();
        outcome
    })
}

fn write_seed_terminal(
    output: &mut File,
    run_id: u64,
    seed: u64,
    counters: &SeedCounters,
    status: &str,
    failure: Option<&str>,
    duration: f64,
) -> Result<()> {
    let mut row = serde_json::to_value(counters)?;
    row["kind"] = json!("seed_terminal");
    row["runId"] = json!(run_id);
    row["seed"] = json!(seed);
    row["status"] = json!(status);
    row["failure"] = json!(failure);
    row["durationSec"] = json!(duration);
    write_json_line(output, &row)
}

fn source_revision() -> (String, bool) {
    let root = env!("CARGO_MANIFEST_DIR");
    let rev = sp1_e2e::source_revision();
    let dirty = std::process::Command::new("git")
        .args(["-C", root, "status", "--porcelain"])
        .output()
        .ok()
        .map(|out| {
            if out.status.success() {
                !out.stdout.is_empty()
            } else {
                std::env::var("SOURCE_REVISION").ok().as_deref() != Some(rev.as_str())
            }
        })
        .unwrap_or(true);
    (rev, dirty)
}


fn sp1_sdk_version() -> String {
    include_str!("../../../Cargo.lock")
        .split("[[package]]")
        .find(|entry| entry.lines().any(|line| line == "name = \"sp1-sdk\""))
        .and_then(|entry| {
            entry.lines().find_map(|line| {
                line.strip_prefix("version = \"")
                    .and_then(|value| value.strip_suffix('"'))
            })
        })
        .unwrap_or("unavailable")
        .to_string()
}

fn validate_preflight(record: &Value, revision: &str, host: &str, cli: &Cli) -> Result<()> {
    if record["kind"].as_str() != Some("e2_preflight")
        || record["protocolVersion"].as_u64() != Some(2)
        || record["sourceRevision"].as_str() != Some(revision)
        || record["computeHost"].as_str() != Some(host)
        || record["hardware"]["hostname"].as_str() != Some(host)
        || record["software"]["sp1_version"].as_str() != Some(sp1_sdk_version().as_str())
        || record["fabricGateway"].as_str() != Some(cli.fabric_gateway.as_str())
        || record["anchorServer"].as_str() != Some(cli.anchor_server.as_str())
    {
        bail!("E2 preflight source/host/SP1/endpoints differ from this binary and runtime");
    }
    let expected_kind = if cli.local_smoke { "local-smoke" } else { "formal" };
    if record["validationKind"].as_str() != Some(expected_kind) {
        bail!("E2 preflight validation kind differs from this run");
    }
    if cli.local_smoke {
        if record["prover"].as_str() != Some("cpu")
            || record["hardware"]["gpu_model_driver"].as_str() != Some("N/A")
            || record["hardware"]["cuda_toolkit"].as_str() != Some("N/A")
            || record["gpuUnavailableReason"]
                .as_str()
                .is_none_or(|reason| reason.is_empty())
        {
            bail!("local E2 needs CPU provenance and an explicit GPU/CUDA N/A reason");
        }
    }
    for key in [
        "cpu_model",
        "cpu_logical",
        "ram_bytes",
        "gpu_model_driver",
        "cuda_toolkit",
        "os",
    ] {
        if record["hardware"][key].is_null() || record["hardware"][key].as_str() == Some("") {
            bail!("E2 preflight is missing hardware {key}");
        }
    }
    for key in ["rustc", "cargo"] {
        if record["software"][key]
            .as_str()
            .is_none_or(|value| value.is_empty())
        {
            bail!("E2 preflight is missing toolchain {key}");
        }
    }
    let topology = &record["topology"];
    let runtime = topology
        .get("runtime")
        .map_or(Some("docker"), Value::as_str);
    if runtime == Some("native") {
        let sha256 = |value: &Value| {
            value.as_str().is_some_and(|text| {
                text.len() == 64
                    && text
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        };
        if topology["sourceRevision"].as_str() != Some(revision)
            || topology["computeHost"].as_str() != Some(host)
            || !topology["jobId"].as_str().is_some_and(|s| {
                !s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit())
            })
            || !sha256(&topology["channelBlockSHA256"])
            || topology["anvilChainId"].as_str() != Some("0x7a69")
            || topology["anvilClientVersion"]
                .as_str()
                .is_none_or(|s| s.is_empty())
        {
            bail!("native E2 topology source/host/allocation/channel/Anvil provenance differs");
        }
        let expected = [
            "orderer1",
            "orderer2",
            "orderer3",
            "peer1",
            "peer2",
            "chaincode1",
            "chaincode2",
            "gateway",
            "anvil",
        ];
        let processes = topology["fabricProcesses"]
            .as_object()
            .ok_or_else(|| anyhow!("native E2 is missing process provenance"))?;
        if processes.len() != expected.len()
            || expected.iter().any(|name| !processes.contains_key(*name))
        {
            bail!("native E2 requires owned 2peer/3Raft/chaincode/Gateway/Anvil processes");
        }
        let mut pids = HashSet::new();
        let mut owners = HashSet::new();
        for process in processes.values() {
            if ["pid", "startTicks"]
                .iter()
                .any(|key| process[key].as_u64().is_none_or(|v| v == 0))
                || process["uid"].as_u64().is_none()
                || process["executable"]
                    .as_str()
                    .is_none_or(|path| !PathBuf::from(path).is_absolute())
                || !sha256(&process["executableSHA256"])
            {
                bail!("native E2 process identity/binary provenance is missing");
            }
            pids.insert(process["pid"].as_u64().unwrap());
            owners.insert(process["uid"].as_u64().unwrap());
        }
        if pids.len() != expected.len() || owners.len() != 1 {
            bail!("native E2 processes need distinct PIDs and one allocation owner");
        }
        let definitions = topology["committedDefinitions"]
            .as_array()
            .ok_or_else(|| anyhow!("native E2 is missing committed chaincode definitions"))?;
        if definitions.len() != 2
            || definitions[0] != definitions[1]
            || definitions[0]["sequence"].as_u64() != Some(1)
            || definitions[0]["version"].as_str() != Some("1.0")
            || definitions[0]["endorsement_plugin"].as_str() != Some("escc")
            || definitions[0]["validation_plugin"].as_str() != Some("vscc")
            || definitions[0]["validation_parameter"].as_str()
                != Some("CiwSDBIKCAISAggAEgIIARoNEgsKB09yZzFNU1AQAxoNEgsKB09yZzJNU1AQAw==")
            || definitions[0]["approvals"] != json!({"Org1MSP":true,"Org2MSP":true})
        {
            bail!("native E2 peers must agree on the two-org AND endorsement definition");
        }
        let ledgers = topology["ledgerInfo"]
            .as_array()
            .ok_or_else(|| anyhow!("native E2 is missing peer ledgers"))?;
        if ledgers.len() != 2
            || ledgers[0] != ledgers[1]
            || ledgers[0]["height"].as_u64().is_none_or(|v| v < 5)
            || ["currentBlockHash", "previousBlockHash"]
                .iter()
                .any(|key| ledgers[0][key].as_str().is_none_or(|v| v.is_empty()))
        {
            bail!("native E2 peers must agree on committed ledger state");
        }
        return Ok(());
    }
    if runtime != Some("docker") {
        bail!("unsupported E2 topology runtime");
    }
    let expected = [
        "e2-orderer1.example.com",
        "e2-orderer2.example.com",
        "e2-orderer3.example.com",
        "e2-peer0.org1.example.com",
        "e2-peer0.org2.example.com",
    ];
    let containers = record["topology"]["fabricContainers"]
        .as_object()
        .ok_or_else(|| anyhow!("E2 preflight omits observed Fabric topology"))?;
    if containers.len() != expected.len()
        || expected.iter().any(|name| !containers.contains_key(*name))
        || record["topology"]["anvilChainId"].as_str() != Some("0x7a69")
        || record["topology"]["anvilClientVersion"]
            .as_str()
            .is_none_or(|value| value.is_empty())
    {
        bail!("E2 preflight topology differs from 2org/2peer/3Raft and Anvil31337");
    }
    for container in containers.values() {
        for key in ["id", "image"] {
            if container[key].as_str().is_none_or(|value| value.is_empty()) {
                bail!("E2 preflight omits container/image provenance");
            }
        }
    }
    Ok(())
}

fn global_lot_id(run_id: u64, seed: u64, ordinal: u64) -> Result<u64> {
    if seed > 999 || ordinal >= 1_000_000 {
        bail!("seed/lot namespace exhausted");
    }
    run_id
        .checked_mul(1_000_000_000)
        .and_then(|v| {
            seed.checked_mul(1_000_000)
                .and_then(|offset| v.checked_add(offset))
        })
        .and_then(|v| v.checked_add(ordinal))
        .ok_or_else(|| anyhow!("run/seed/lot ID overflow"))
}

fn schedule_fingerprint(schedules: &[LotSchedule]) -> Result<String> {
    let schedule: Vec<_> = schedules
        .iter()
        .map(|lot| json!({"ordinal":lot.lot_id,"ingestAtMs":lot.ingest_at_ms}))
        .collect();
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&schedule)?)))
}

fn validate_policy_manifest(
    manifest: &Value,
    program_key: &str,
    run_id: u64,
    revision: &str,
    validation_kind: &str,
) -> Result<()> {
    if manifest["protocolVersion"].as_u64() != Some(2)
        || manifest["runId"].as_u64() != Some(run_id)
        || manifest["sourceRevision"].as_str() != Some(revision)
        || manifest["sourceDirty"].as_bool() != Some(false)
        || manifest["validationKind"].as_str() != Some(validation_kind)
        || manifest["leafProgramVKey"]
            .as_str()
            .or_else(|| manifest["programVKey"].as_str())
            != Some(program_key)
    {
        bail!("trusted manifest must match policy-v2, clean source revision, validation kind, run ID and pinned leaf program key");
    }
    let pairs = manifest["acceptedPolicies"]
        .as_array()
        .filter(|pairs| !pairs.is_empty())
        .ok_or_else(|| anyhow!("trusted acceptedPolicies must be nonempty"))?;
    for pair in pairs {
        for field in ["certificateRoot", "polygonCommitment"] {
            let raw = pair[field]
                .as_str()
                .and_then(|raw| raw.strip_prefix("0x"))
                .ok_or_else(|| anyhow!("trusted policy root must be 0x-prefixed hex"))?;
            if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("trusted policy root must be 32-byte hex");
            }
        }
    }
    Ok(())
}

fn require_trusted_pair(
    manifest: &Value,
    registry: &eudr_policy::registry::RegistrySnapshot,
) -> Result<()> {
    let pair = json!({"certificateRoot":bytes32(registry.root()),"polygonCommitment":bytes32(eudr_policy::polygon_commitment(&registry.polygon,registry.polygon_nonce))});
    if !manifest["acceptedPolicies"]
        .as_array()
        .is_some_and(|pairs| pairs.contains(&pair))
    {
        bail!("prebuilt workload policy root pair is absent from POLICY_MANIFEST; no Fabric events posted");
    }
    Ok(())
}

fn prepare_policy_manifest<P: Prover>(cli: &Cli, prover: &P, path: &PathBuf) -> Result<()> {
    let run_id = cli.run_id.unwrap_or_else(default_run_id);
    let (revision, dirty) = source_revision();
    if dirty {
        bail!("E2 trusted manifest preparation requires a clean source checkout");
    }
    // Setup returns program keys only; neither prove nor execute nor RPC is used.
    let leaf = setup_policy_prover(prover).map_err(|error| anyhow!(error))?;
    let aggregate = setup_epoch_prover(prover).map_err(|error| anyhow!(error))?;
    let mut pairs = Vec::new();
    let mut workload_seeds = Vec::new();
    for seed in 1..=cli.seeds {
        let schedules = lot_schedules(seed, cli.lambda_events_per_min, cli.duration_min);
        let hash = schedule_fingerprint(&schedules)?;
        let last = schedules
            .last()
            .and_then(|lot| lot.ingest_at_ms.last())
            .copied()
            .unwrap_or(0);
        let plans = prepare_lots(schedules, seed, run_id)?;
        let events: Vec<_> = plans
            .iter()
            .flat_map(|lot| lot.events.iter().cloned())
            .collect();
        let registry = benchmark_registry(seed, &events).map_err(|error| anyhow!(error))?;
        let pair = json!({"certificateRoot":bytes32(registry.root()),"polygonCommitment":bytes32(eudr_policy::polygon_commitment(&registry.polygon,registry.polygon_nonce))});
        workload_seeds.push(
            json!({"seed":seed,"scheduledEvents":events.len(),"scheduledLots":plans.len(),
            "scheduleSha256":hash,"lastScheduledAtMs":last,"policy":pair}),
        );
        pairs.push(pair);
    }
    let manifest = json!({"protocolVersion":2,"runId":run_id,"sourceRevision":revision,"sourceDirty":dirty,
        "producerMode":"event-concurrent-v2",
        "validationKind":if cli.local_smoke {"local-smoke"} else {"formal"},
        "leafProgramVKey":leaf.verifying_key().bytes32().to_string(),"aggregateProgramVKey":aggregate.verifying_key().bytes32().to_string(),
        "leafVKeyDigest":bytes32(leaf.verifying_key().hash_bytes()),"aggregateVKeyDigest":bytes32(aggregate.verifying_key().hash_bytes()),
        "lambdaEventsPerMin":cli.lambda_events_per_min,"durationMin":cli.duration_min,"seeds":cli.seeds,
        "pacingMaxLagMs":cli.pacing_max_lag_ms,
        "acceptedPolicies":pairs,"workloadSeeds":workload_seeds,"preparation":"deterministic synthetic issuer fixture; setup only; no proofs or network posts"});
    let mut file = create_output(path)?;
    serde_json::to_writer_pretty(&mut file, &manifest)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    println!(
        "Prepared trusted policy manifest: {} (run ID {run_id})",
        path.display()
    );
    Ok(())
}

struct LotSchedule {
    lot_id: u64,
    ingest_at_ms: Vec<u64>,
}

fn lot_schedules(seed: u64, lambda_events_per_min: f64, duration_min: f64) -> Vec<LotSchedule> {
    let events = generate_poisson_event_stream(seed, lambda_events_per_min, duration_min);
    accumulate_lots(&events, seed)
        .into_iter()
        .map(|lot| LotSchedule {
            lot_id: lot.lot_id as u64,
            ingest_at_ms: lot
                .events
                .into_iter()
                .map(|event| event.ingest_at_ms)
                .collect(),
        })
        .collect()
}

fn validate_cli(cli: &Cli) -> Result<()> {
    if !cli.lambda_events_per_min.is_finite() || cli.lambda_events_per_min <= 0.0 {
        bail!("--lambda-events-per-min must be positive");
    }
    if !cli.duration_min.is_finite() || cli.duration_min <= 0.0 || cli.seeds == 0 {
        bail!("--duration-min and --seeds must be positive");
    }
    if cli.pacing_max_lag_ms.is_some_and(|limit| (limit as f64) >= cli.duration_min * 60_000.0)
        || (cli.out.is_some() && !cli.accelerated && cli.pacing_max_lag_ms.is_none())
    {
        bail!("paced E2 runtime requires a predeclared pacing-max-lag-ms within the workload horizon");
    }
    if cli.seeds > 999
        || cli.queue_capacity == 0
        || cli.queue_capacity > 65_536
        || !cli.queue_wait_timeout_sec.is_finite()
        || !(0.0..=3600.0).contains(&cli.queue_wait_timeout_sec)
    {
        bail!(
            "seeds must be 1..999, queue capacity 1..65536, queue timeout finite 0..3600 seconds"
        );
    }
    if cli.local_smoke {
        if !matches!(cli.prover, ProverKind::Cpu)
            || cli.seeds != 1
            || !cli.accelerated
            || cli.queue_capacity > 2
            || cli.queue_wait_timeout_sec > 10.0
        {
            bail!("local E2 requires CPU, --accelerated, one seed, queue capacity <=2 and queue timeout <=10 seconds");
        }
        validate_local_workload(cli.lambda_events_per_min, cli.duration_min)?;
        if cli.out.is_some() && cli.preflight.is_none() {
            bail!("local E2 runtime requires --preflight from the observed private stack");
        }
    }
    let destination = match (&cli.out, &cli.prepare_policy_manifest) {
        (Some(path), None) | (None, Some(path)) => path,
        _ => bail!(
            "provide exactly one of --out (runtime) or --prepare-policy-manifest (setup only)"
        ),
    };
    if !destination.is_absolute()
        || destination
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        bail!("--out must be a new absolute path without .. outside the Git checkout");
    }
    Ok(())
}

fn validate_local_workload(lambda_events_per_min: f64, duration_min: f64) -> Result<()> {
    if lambda_events_per_min * duration_min > 32.0 {
        bail!("local E2 expected event volume exceeds bounded preparation budget");
    }
    let events = generate_poisson_event_stream(1, lambda_events_per_min, duration_min);
    if !(8..=16).contains(&events.len()) {
        bail!("local E2 canonical event cap requires 8..16 events; schedule has {}", events.len());
    }
    let lots = accumulate_lots(&events, 1);
    if lots.is_empty() || lots.iter().map(|lot| lot.events.len()).sum::<usize>() != events.len() {
        bail!("local E2 needs at least one complete lot and exact event accounting");
    }
    Ok(())
}

fn create_output(path: &PathBuf) -> Result<File> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("output needs a parent directory"))?;
    let checkout = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .ok_or_else(|| anyhow!("cannot locate Git checkout"))?
        .canonicalize()?;
    let mut ancestor = parent;
    while !ancestor.exists() {
        ancestor = ancestor
            .parent()
            .ok_or_else(|| anyhow!("output has no existing parent"))?;
    }
    if ancestor.canonicalize()?.starts_with(&checkout) {
        bail!("output must be outside the Git checkout");
    }
    fs::create_dir_all(parent)?;
    if parent.canonicalize()?.starts_with(&checkout) {
        bail!("output resolves inside the Git checkout");
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create new {}", path.display()))
}

fn write_json_line(output: &mut File, value: &Value) -> Result<()> {
    serde_json::to_writer(&mut *output, value)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}

fn bytes32(value: [u8; 32]) -> String {
    format!("0x{}", hex::encode(value))
}

fn fixture_proof_bytes(fixture: &str) -> Result<usize> {
    let fixture: Value = serde_json::from_str(fixture)?;
    let proof = fixture["proof"]
        .as_str()
        .ok_or_else(|| anyhow!("SP1 fixture has no proof"))?;
    let hex = proof.strip_prefix("0x").unwrap_or(proof);
    if hex.len() % 2 != 0 {
        bail!("SP1 fixture has odd-length proof bytes");
    }
    Ok(hex.len() / 2)
}

fn percentile(values: &[f64], percentage: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = (percentage / 100.0) * (sorted.len() - 1) as f64;
    let low = rank.floor() as usize;
    let high = rank.ceil() as usize;
    sorted[low] + (sorted[high] - sorted[low]) * (rank - low as f64)
}

fn default_run_id() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after Unix epoch")
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partially_offered_lot_is_failed_not_unoffered() {
        assert_eq!(lot_terminal_status(false, true), "failed");
        assert_eq!(lot_terminal_status(false, false), "not_offered");
        assert_eq!(lot_terminal_status(true, true), "failed");
    }

    #[test]
    fn paced_runtime_requires_predeclared_lag_limit() {
        let missing = Cli::try_parse_from(["e2", "--out", "/tmp/e2-raw.jsonl"]).unwrap();
        assert!(validate_cli(&missing).is_err());
        let valid = Cli::try_parse_from([
            "e2", "--out", "/tmp/e2-raw.jsonl", "--pacing-max-lag-ms", "1000",
        ]).unwrap();
        assert!(validate_cli(&valid).is_ok());
    }

    #[test]
    fn offer_trace_preserves_scheduled_and_actual_times() {
        let mut counters = SeedCounters::default();
        counters.record_offer(1, 100, 120);
        counters.record_offer(1, 110, 450);
        let row = serde_json::to_value(&counters).unwrap();
        assert_eq!(row["offeredEvents"], 2);
        assert_eq!(row["lastOfferedAtMs"], 450);
        assert_eq!(row["offeredTimingMs"], json!([[1, 100, 120], [1, 110, 450]]));
    }

    #[test]
    fn last_offer_is_latest_timestamp_when_workers_report_out_of_order() {
        let mut counters = SeedCounters::default();
        counters.record_offer(2, 200, 300);
        counters.record_offer(1, 100, 120);
        assert_eq!(counters.last_offered_at_ms, Some(300));
    }

    #[test]
    fn independent_lots_start_before_slow_fabric_response() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::AtomicUsize;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&accepted);
        let server = thread::spawn(move || {
            let end = Instant::now() + Duration::from_secs(2);
            let mut handlers = Vec::new();
            while Instant::now() < end && seen.load(Ordering::Acquire) < 2 {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let count = Arc::clone(&seen);
                        handlers.push(thread::spawn(move || {
                            stream.set_nonblocking(false).unwrap();
                            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                            let mut request = [0; 2048];
                            stream.read(&mut request).unwrap();
                            count.fetch_add(1, Ordering::Release);
                            let wait = Instant::now() + Duration::from_millis(400);
                            while count.load(Ordering::Acquire) < 2 && Instant::now() < wait {
                                thread::sleep(Duration::from_millis(2));
                            }
                            let _ = stream.write_all(b"HTTP/1.1 500 Error\r\nContent-Length: 0\r\n\r\n");
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(2)),
                    Err(e) => panic!("test listener: {e}"),
                }
            }
            for handler in handlers { handler.join().unwrap(); }
        });
        let plans = (1..=2).map(|ordinal| PlannedLot {
            lot_id: ordinal, ordinal, epoch_id: ordinal,
            events: benchmark_events_for_lot(1, ordinal, ordinal, ordinal * 100, 8).unwrap(),
            ingest_at_ms: vec![0; 8],
        }).collect();
        let (sender, receiver) = mpsc::sync_channel(8);
        let producer = spawn_fabric_producer(
            FabricGateway::from_url(&format!("http://{address}")).unwrap(), sender, plans, 1,
            false, Duration::from_millis(1), Arc::new(AtomicBool::new(false)),
            Arc::new(Mutex::new(SeedCounters::default())), 8,
        );
        let outcome = producer.join().unwrap();
        drop(receiver);
        server.join().unwrap();
        assert!(accepted.load(Ordering::Acquire) >= 2);
        assert!(outcome.failure.is_some());
    }

    #[test]
    fn slow_fabric_commits_do_not_delay_later_offers_of_the_same_lot() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use std::collections::HashMap;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let finished = Arc::new(AtomicBool::new(false));
        let server_done = Arc::clone(&finished);
        let store = Arc::new(Mutex::new(HashMap::<u64, Value>::new()));
        let server = thread::spawn(move || {
            let mut handlers = Vec::new();
            while !server_done.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let store = Arc::clone(&store);
                        handlers.push(thread::spawn(move || {
                            stream.set_nonblocking(false).unwrap();
                            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                            let mut buf = Vec::new();
                            let mut chunk = [0u8; 4096];
                            let (header_end, body_len) = loop {
                                let n = stream.read(&mut chunk).unwrap();
                                assert!(n > 0);
                                buf.extend_from_slice(&chunk[..n]);
                                if let Some(end) = buf.windows(4).position(|v| v == b"\r\n\r\n") {
                                    let header = String::from_utf8_lossy(&buf[..end]);
                                    let len = header.lines().find_map(|line| line.strip_prefix("Content-Length: "))
                                        .unwrap().parse::<usize>().unwrap();
                                    break (end + 4, len);
                                }
                            };
                            while buf.len() < header_end + body_len {
                                let n = stream.read(&mut chunk).unwrap();
                                assert!(n > 0);
                                buf.extend_from_slice(&chunk[..n]);
                            }
                            let header = String::from_utf8_lossy(&buf[..header_end]);
                            let (status, body) = if header.starts_with("POST ") {
                                let value: Value = serde_json::from_slice(&buf[header_end..header_end + body_len]).unwrap();
                                let bytes = STANDARD.decode(value["canonicalEvent"].as_str().unwrap()).unwrap();
                                let id = u64::from_be_bytes(bytes[1..9].try_into().unwrap());
                                thread::sleep(Duration::from_millis(400)); // commit-waiting latency
                                store.lock().unwrap().insert(id, json!({"eventId":id.to_string(),
                                    "canonicalEvent":value["canonicalEvent"], "digest":value["digest"]}));
                                (201, String::new())
                            } else {
                                let path = header.lines().next().unwrap().split_whitespace().nth(1).unwrap();
                                let id = path.rsplit('/').next().unwrap().parse::<u64>().unwrap();
                                (200, store.lock().unwrap().get(&id).unwrap().to_string())
                            };
                            write!(stream, "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(1)),
                    Err(e) => panic!("test listener: {e}"),
                }
            }
            for handler in handlers { handler.join().unwrap(); }
        });
        // Eight events 50 ms apart with 400 ms commits: serial posting would lag by up to 2.8 s.
        let plans = vec![PlannedLot { lot_id: 1, ordinal: 1, epoch_id: 1,
            events: benchmark_events_for_lot(1, 1, 1, 100, 8).unwrap(), ingest_at_ms: (0..8).map(|i| i * 50).collect() }];
        let counters = Arc::new(Mutex::new(SeedCounters::default()));
        let (sender, receiver) = mpsc::sync_channel(1);
        let producer = spawn_fabric_producer(FabricGateway::from_url(&format!("http://{address}")).unwrap(),
            sender, plans, 1, false, Duration::from_secs(5), Arc::new(AtomicBool::new(false)), Arc::clone(&counters), 1);
        let outcome = producer.join().unwrap();
        finished.store(true, Ordering::Release);
        server.join().unwrap();
        assert!(outcome.failure.is_none());
        assert_eq!(receiver.try_recv().unwrap().lot_id, 1);
        let counters = counters.lock().unwrap();
        assert_eq!((counters.offered_events, counters.committed_events, counters.readback_events), (8, 8, 8));
        let max_lag = counters.offered_timing_ms.iter().map(|v| v[2].saturating_sub(v[1])).max().unwrap();
        assert!(max_lag < 200, "offer lag {max_lag} ms");
        assert!(counters.fabric_post_timing_ms.iter().all(|entry| entry[2] >= 400 && entry[3] == 1));
    }

    fn exercise_concurrent_lots(lot_count: u64, saturated: bool, queue_timeout: Duration) -> u64 {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::collections::HashMap;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let finished = Arc::new(AtomicBool::new(false));
        let server_done = Arc::clone(&finished);
        let store = Arc::new(Mutex::new(HashMap::<u64, Value>::new()));
        let server = thread::spawn(move || {
            let mut handlers: Vec<thread::JoinHandle<()>> = Vec::new();
            while !server_done.load(Ordering::Acquire) {
                let mut i = 0;
                while i < handlers.len() {
                    if handlers[i].is_finished() { handlers.swap_remove(i).join().unwrap(); }
                    else { i += 1; }
                }
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let store = Arc::clone(&store);
                        handlers.push(thread::spawn(move || {
                            stream.set_nonblocking(false).unwrap();
                            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                            let mut buf = Vec::new();
                            let mut chunk = [0u8; 4096];
                            let (header_end, body_len) = loop {
                                let n = stream.read(&mut chunk).unwrap();
                                assert!(n > 0);
                                buf.extend_from_slice(&chunk[..n]);
                                if let Some(end) = buf.windows(4).position(|v| v == b"\r\n\r\n") {
                                    let header = String::from_utf8_lossy(&buf[..end]);
                                    let len = header.lines().find_map(|line| line.strip_prefix("Content-Length: "))
                                        .unwrap().parse::<usize>().unwrap();
                                    break (end + 4, len);
                                }
                            };
                            while buf.len() < header_end + body_len {
                                let n = stream.read(&mut chunk).unwrap();
                                assert!(n > 0);
                                buf.extend_from_slice(&chunk[..n]);
                            }
                            let header = String::from_utf8_lossy(&buf[..header_end]);
                            let (status, body) = if header.starts_with("POST ") {
                                let value: Value = serde_json::from_slice(&buf[header_end..header_end + body_len]).unwrap();
                                let bytes = STANDARD.decode(value["canonicalEvent"].as_str().unwrap()).unwrap();
                                let id = u64::from_be_bytes(bytes[1..9].try_into().unwrap());
                                if id == 100 { thread::sleep(Duration::from_millis(150)); }
                                store.lock().unwrap().insert(id, json!({"eventId":id.to_string(),
                                    "canonicalEvent":value["canonicalEvent"], "digest":value["digest"]}));
                                (201, String::new())
                            } else {
                                let path = header.lines().next().unwrap().split_whitespace().nth(1).unwrap();
                                let id = path.rsplit('/').next().unwrap().parse::<u64>().unwrap();
                                (200, store.lock().unwrap().get(&id).unwrap().to_string())
                            };
                            write!(stream, "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(1)),
                    Err(e) => panic!("test listener: {e}"),
                }
            }
            for handler in handlers { handler.join().unwrap(); }
        });
        let plans = (1..=lot_count).map(|ordinal| PlannedLot {
            lot_id: ordinal, ordinal, epoch_id: ordinal,
            events: benchmark_events_for_lot(1, ordinal, ordinal, ordinal * 100, 8).unwrap(),
            ingest_at_ms: vec![0; 8],
        }).collect();
        let counters = Arc::new(Mutex::new(SeedCounters::default()));
        let capacity = if saturated { 1 } else { 8 };
        let (sender, receiver) = mpsc::sync_channel(capacity);
        let producer = spawn_fabric_producer(FabricGateway::from_url(&format!("http://{address}")).unwrap(),
            sender, plans, 1, false, queue_timeout, Arc::new(AtomicBool::new(false)),
            Arc::clone(&counters), capacity);
        let (outcome, received) = if saturated {
            let outcome = producer.join().unwrap();
            (outcome, receiver.iter().map(|lot| lot.lot_id).collect::<Vec<_>>())
        } else {
            let received = receiver.iter().map(|lot| lot.lot_id).collect::<Vec<_>>();
            (producer.join().unwrap(), received)
        };
        finished.store(true, Ordering::Release);
        server.join().unwrap();
        assert!(outcome.failure.is_none());
        let counters = counters.lock().unwrap();
        assert_eq!((counters.offered_events, counters.committed_events, counters.readback_events),
                   (lot_count as usize * 8, lot_count as usize * 8, lot_count as usize * 8));
        assert_eq!(counters.fabric_post_timing_ms.len(), lot_count as usize * 8);
        assert!(counters.fabric_post_timing_ms.iter().any(|entry| entry[0] == 1 && entry[2] >= 100 && entry[3] == 1));
        if saturated {
            assert_eq!(received, vec![1]);
            assert_eq!(counters.saturated_lots, lot_count as usize - 1);
            assert_eq!(outcome.committed_lots.len(), lot_count as usize);
            assert_eq!(outcome.failures.len(), lot_count as usize - 1);
            assert!(outcome.failures.values().all(|(stage, _)| *stage == "queue_saturated"));
        } else {
            assert_eq!(received, (1..=lot_count).collect::<Vec<_>>());
            assert!(outcome.failures.is_empty());
        }
        assert_eq!(counters.last_offered_at_ms, counters.offered_timing_ms.iter().map(|v| v[2]).max());
        let last_first = counters.offered_timing_ms.iter().filter(|v| v[0] == 1).map(|v| v[2]).max().unwrap();
        let first_second = counters.offered_timing_ms.iter().filter(|v| v[0] == 2).map(|v| v[2]).min().unwrap();
        assert!(first_second <= last_first);
        counters.offered_timing_ms.iter().filter(|v| v[0] == lot_count).map(|v| v[2]).min().unwrap()
    }

    #[test]
    fn concurrent_lots_release_in_schedule_order_after_readback() {
        exercise_concurrent_lots(2, false, Duration::from_millis(1));
    }

    #[test]
    fn concurrent_window_preserves_saturated_lots_with_slow_consumer() {
        exercise_concurrent_lots(40, true, Duration::from_millis(1));
    }

    #[test]
    fn full_proof_queue_does_not_repeat_a_timeout_for_each_waiting_lot() {
        let last_lot_first_offer = exercise_concurrent_lots(40, true, Duration::from_secs(1));
        assert!(last_lot_first_offer < 5_000, "last lot offered at {last_lot_first_offer} ms");
    }

    #[test]
    fn cancelled_lot_is_not_counted_as_offered_before_first_event() {
        let plans = vec![PlannedLot { lot_id: 1, ordinal: 1, epoch_id: 1,
            events: benchmark_events_for_lot(1, 1, 1, 100, 8).unwrap(),
            ingest_at_ms: vec![5_000; 8] }];
        let counters = Arc::new(Mutex::new(SeedCounters::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let (sender, receiver) = mpsc::sync_channel(1);
        let producer = spawn_fabric_producer(FabricGateway::from_url("http://127.0.0.1:1").unwrap(),
            sender, plans, 1, false, Duration::ZERO, Arc::clone(&stop), Arc::clone(&counters), 1);
        thread::sleep(Duration::from_millis(100));
        stop.store(true, Ordering::Release);
        producer.join().unwrap();
        drop(receiver);
        let counters = counters.lock().unwrap();
        assert_eq!((counters.offered_lots, counters.offered_events), (0, 0));
    }

    #[test]
    fn fabric_failure_after_first_ack_preserves_partial_offer() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for status in [201, 500] {
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(e) => panic!("test listener: {e}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut buf = Vec::new();
                let mut chunk = [0; 4096];
                let total = loop {
                    let n = stream.read(&mut chunk).unwrap();
                    assert!(n > 0);
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(end) = buf.windows(4).position(|v| v == b"\r\n\r\n") {
                        let header = String::from_utf8_lossy(&buf[..end]);
                        let len = header.lines().find_map(|line| line.strip_prefix("Content-Length: "))
                            .unwrap().parse::<usize>().unwrap();
                        break end + 4 + len;
                    }
                };
                while buf.len() < total {
                    let n = stream.read(&mut chunk).unwrap();
                    assert!(n > 0);
                    buf.extend_from_slice(&chunk[..n]);
                }
                write!(stream, "HTTP/1.1 {status} OK\r\nContent-Length: 0\r\n\r\n").unwrap();
            }
        });
        // Spaced arrivals: the second post fails before the third event is due, so the lot stops offering.
        let plans = vec![PlannedLot { lot_id: 1, ordinal: 1, epoch_id: 1,
            events: benchmark_events_for_lot(1, 1, 1, 100, 8).unwrap(), ingest_at_ms: (0..8).map(|i| i * 400).collect() }];
        let counters = Arc::new(Mutex::new(SeedCounters::default()));
        let (sender, receiver) = mpsc::sync_channel(1);
        let producer = spawn_fabric_producer(FabricGateway::from_url(&format!("http://{address}")).unwrap(),
            sender, plans, 1, false, Duration::ZERO, Arc::new(AtomicBool::new(false)), Arc::clone(&counters), 1);
        let outcome = producer.join().unwrap();
        server.join().unwrap();
        assert!(receiver.try_recv().is_err());
        assert_eq!(outcome.failures.get(&1).unwrap().0, "fabric");
        assert!(!outcome.committed_lots.contains(&1));
        let counts = counters.lock().unwrap();
        assert_eq!((counts.offered_lots, counts.offered_events, counts.committed_events), (1, 2, 1));
        assert_eq!(counts.fabric_post_timing_ms.len(), 2);
        assert_eq!(counts.fabric_post_timing_ms.iter().map(|entry| entry[3]).collect::<Vec<_>>(), vec![1, 0]);
        assert_eq!(lot_terminal_status(false, counts.offered_timing_ms.iter().any(|row| row[0] == 1)), "failed");
    }

    #[test]
    fn schedule_hash_matches_trace_audit_encoding() {
        let schedules = vec![
            LotSchedule { lot_id: 1, ingest_at_ms: vec![0, 1, 2] },
            LotSchedule { lot_id: 2, ingest_at_ms: vec![3, 4] },
        ];
        assert_eq!(schedule_fingerprint(&schedules).unwrap(),
            "7ce27e334871047fff11f22d42baf9daeed4727d0518295c5a401942ef3245a9");
    }

    #[test]
    fn native_preflight_requires_owned_process_and_two_org_provenance() {
        let cli = Cli::try_parse_from([
            "e2_real_benchmark",
            "--fabric-gateway",
            "http://127.0.0.1:18080",
            "--anchor-server",
            "http://127.0.0.1:18546",
        ])
        .unwrap();
        let mut record = json!({"kind":"e2_preflight", "protocolVersion":2,
            "sourceRevision":"b".repeat(40), "computeHost":"fixture", "validationKind":"formal",
            "fabricGateway":cli.fabric_gateway, "anchorServer":cli.anchor_server,
            "hardware":{"hostname":"fixture", "cpu_model":"fixture", "cpu_logical":4,
                "ram_bytes":64000, "gpu_model_driver":"fixture", "cuda_toolkit":"fixture", "os":"fixture"},
            "software":{"sp1_version":sp1_sdk_version(), "rustc":"fixture", "cargo":"fixture"},
            "topology":{"runtime":"native", "sourceRevision":"b".repeat(40), "computeHost":"fixture",
                "jobId":"123", "channelBlockSHA256":"c".repeat(64), "fabricProcesses":{},
                "anvilChainId":"0x7a69", "anvilClientVersion":"anvil/v1.8.6",
                "committedDefinitions":[], "ledgerInfo":[]}});
        for (i, name) in [
            "orderer1",
            "orderer2",
            "orderer3",
            "peer1",
            "peer2",
            "chaincode1",
            "chaincode2",
            "gateway",
            "anvil",
        ]
        .iter()
        .enumerate()
        {
            record["topology"]["fabricProcesses"][*name] = json!({"pid":i+100, "startTicks":42,
                "uid":1000, "executable":format!("/prepared/{name}"), "executableSHA256":"d".repeat(64)});
        }
        let definition = json!({"sequence":1, "version":"1.0", "endorsement_plugin":"escc", "validation_plugin":"vscc",
            "validation_parameter":"CiwSDBIKCAISAggAEgIIARoNEgsKB09yZzFNU1AQAxoNEgsKB09yZzJNU1AQAw==",
            "approvals":{"Org1MSP":true,"Org2MSP":true}});
        record["topology"]["committedDefinitions"] = json!([definition, definition]);
        let ledger =
            json!({"height":5, "currentBlockHash":"current", "previousBlockHash":"previous"});
        record["topology"]["ledgerInfo"] = json!([ledger, ledger]);
        assert!(validate_preflight(&record, &"b".repeat(40), "fixture", &cli).is_ok());
        for broken in [
            {
                let mut v = record.clone();
                v["topology"]["fabricProcesses"]
                    .as_object_mut()
                    .unwrap()
                    .remove("peer2");
                v
            },
            {
                let mut v = record.clone();
                v["topology"]["fabricProcesses"]["peer1"]["uid"] = json!(2000);
                v
            },
            {
                let mut v = record.clone();
                v["topology"]["fabricProcesses"]["peer1"]["executableSHA256"] = json!("");
                v
            },
            {
                let mut v = record.clone();
                v["topology"]["sourceRevision"] = json!("a".repeat(40));
                v
            },
            {
                let mut v = record.clone();
                v["topology"]["computeHost"] = json!("another-host");
                v
            },
            {
                let mut v = record.clone();
                v["topology"]["committedDefinitions"][0]["approvals"]["Org2MSP"] = json!(false);
                v
            },
            {
                let mut v = record.clone();
                v["topology"]["ledgerInfo"][1]["height"] = json!(6);
                v
            },
            {
                let mut v = record.clone();
                v["topology"]["runtime"] = json!("unknown");
                v
            },
        ] {
            assert!(validate_preflight(&broken, &"b".repeat(40), "fixture", &cli).is_err());
        }
    }

    #[test]
    fn seeded_schedule_has_only_provable_lots() {
        let schedules = lot_schedules(7, 480.0, 1.0);
        assert!(!schedules.is_empty());
        assert!(schedules
            .iter()
            .all(|lot| (8..=64).contains(&lot.ingest_at_ms.len())));
    }

    #[test]
    fn percentile_interpolates_between_samples() {
        assert_eq!(percentile(&[10.0, 20.0, 30.0, 40.0], 50.0), 25.0);
    }

    #[test]
    fn local_workload_has_a_hard_cap_on_real_canonical_events() {
        assert!(validate_local_workload(16.0, 1.0).is_ok());
        assert!(validate_local_workload(480.0, 1.0).is_err());
        assert!(validate_local_workload(1.0, 1.0).is_err());
    }

    #[test]
    fn trusted_manifest_rejects_revision_and_validation_kind_mismatch() {
        let key = format!("0x{}", "33".repeat(32));
        let mut manifest = json!({
            "protocolVersion":2,"runId":900002,"sourceRevision":"a".repeat(40),
            "sourceDirty":false,"validationKind":"local-smoke","leafProgramVKey":key,
            "acceptedPolicies":[{"certificateRoot":format!("0x{}", "11".repeat(32)),
                                  "polygonCommitment":format!("0x{}", "22".repeat(32))}]
        });
        assert!(validate_policy_manifest(&manifest, &key, 900002, &"a".repeat(40), "local-smoke").is_ok());
        assert!(validate_policy_manifest(&manifest, &key, 900002, &"b".repeat(40), "local-smoke").is_err());
        assert!(validate_policy_manifest(&manifest, &key, 900002, &"a".repeat(40), "formal").is_err());
        manifest["sourceDirty"] = json!(true);
        assert!(validate_policy_manifest(&manifest, &key, 900002, &"a".repeat(40), "local-smoke").is_err());
    }
}
