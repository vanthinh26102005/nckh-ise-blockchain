#!/usr/bin/env python3
"""Audit policy-v2 E2 accounting. Incomplete/pilot data requires --allow-partial."""
import argparse
import hashlib
import json
import math
import random
import re
from pathlib import Path
from statistics import fmean
from e2_preflight import validate_record as validate_preflight_record

REPO = Path(__file__).resolve().parents[1]
HEX32 = re.compile(r"0x[0-9a-fA-F]{64}$")
WORKLOAD_REASON = "formal workload requires 480 events/min, 60 minutes and exactly 30 seeds"
CONCURRENT_REASON = "concurrent producer is not yet validated for formal E2"
PROTOCOLS = ("full", "measured-saturation")
SATURATION_AMENDMENT = ("declared amendment: at the committed 480 events/min the single-GPU prover saturates; "
                        "queue-saturated lots are measured outcomes when prover-side accounting is complete")


# A one-minute pilot validates the producer (pacing, Fabric commit and readback), not prover capacity.
# Prover-side queue saturation is accepted only when the analyzer proved complete saturation accounting.
def pilot_saturation_reason(reason):
    return reason == "run summary reports incomplete workload" or bool(
        re.fullmatch(r"seed \d+: failed, saturated or incomplete lots", reason))


def validate_producer_pilot(pilot, run):
    """Accept a reviewed same-source paced GPU pilot as real-system producer validation."""
    if not isinstance(pilot, dict):
        raise ValueError("producer validation pilot report must be a JSON object")
    prior = pilot.get("run")
    if not isinstance(prior, dict):
        raise ValueError("producer validation pilot report has no run header")
    expected = {"producerMode": "event-concurrent-v2", "mode": "poisson-paced", "prover": "cuda",
                "validationKind": "formal", "sourceDirty": False, "lambdaEventsPerMin": 480,
                "durationMin": 1, "seeds": 1}
    if any(prior.get(key) != value for key, value in expected.items()):
        raise ValueError("producer validation requires a clean paced one-minute CUDA concurrent-producer pilot")
    for key in ("sourceRevision", "computeHost", "producerMode", "pacingMaxLagMs", "sp1SdkVersion"):
        if prior.get(key) != run.get(key):
            raise ValueError(f"producer validation pilot {key} differs from the run")
    reasons = set(pilot.get("nonformalReasons") or [])
    if (pilot.get("formalComplete") is not False or pilot.get("evidenceClass") != "nonformal-partial"
            or not {CONCURRENT_REASON, WORKLOAD_REASON} <= reasons
            or not all(pilot_saturation_reason(r) for r in reasons - {CONCURRENT_REASON, WORKLOAD_REASON})):
        raise ValueError("producer validation pilot has nonformal reasons beyond its pilot workload")
    if reasons - {CONCURRENT_REASON, WORKLOAD_REASON} and pilot.get("saturationAccountingComplete") is not True:
        raise ValueError("producer validation pilot saturated without complete prover-side accounting")
    if (pilot.get("aggregate") or {}).get("anchoredLots", 0) < 1:
        raise ValueError("producer validation pilot anchored no lot")
    pacing = [seed.get("pacing") for seed in (pilot.get("perSeed") or {}).values()]
    limit = run.get("pacingMaxLagMs")
    if (len(pacing) != 1 or not isinstance(pacing[0], dict) or pacing[0].get("earlyOffers") != 0
            or type(pacing[0].get("maxOfferLagMs")) is not int or type(limit) is not int
            or not 0 <= pacing[0]["maxOfferLagMs"] <= limit):
        raise ValueError("producer validation pilot did not meet its declared pacing limit")
    encoded = json.dumps(pilot, separators=(",", ":"), sort_keys=True).encode()
    return {"pilotRunId": prior.get("runId"), "pilotReportSHA256": hashlib.sha256(encoded).hexdigest(),
            "pilotMaxOfferLagMs": pacing[0]["maxOfferLagMs"]}


def percentile(values, percentage):
    if not values:
        return None
    ordered = sorted(values)
    rank = percentage / 100 * (len(ordered) - 1)
    low, high = int(rank), min(int(rank) + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (rank - low)


def integer(record, key):
    value = record.get(key)
    if type(value) is not int or value < 0:
        raise ValueError(f"{key} must be a nonnegative integer")
    return value


def summarize(rows, scheduled_lots, scheduled_events, terminal=None):
    successes = [row for row in rows if row.get("status") == "ok"]
    latencies = [float(row["fabricAcknowledgementToReceiptMs"]) for row in successes]
    saturated = sum(row.get("failureStage") == "queue_saturated" for row in rows)
    return {
        "scheduledLots": scheduled_lots, "scheduledEvents": scheduled_events,
        "recordedLots": len(rows), "anchoredLots": len(successes),
        "failedLots": sum(row.get("status") != "ok" for row in rows),
        "unrecordedLots": max(0, scheduled_lots - len(rows)) if scheduled_lots is not None else None,
        "completionRate": len(successes) / scheduled_lots if scheduled_lots else None,
        "saturatedLots": saturated, "saturationRate": saturated / scheduled_lots if scheduled_lots else None,
        "medianMs": percentile(latencies, 50), "iqrMs": [percentile(latencies, 25), percentile(latencies, 75)],
        "p95Ms": percentile(latencies, 95), "p99Ms": percentile(latencies, 99),
        "meanMs": fmean(latencies) if latencies else None,
        "latenciesConditionedOnAnchoredLots": True,
        "terminal": terminal,
    }


def seed_confidence_intervals(per_seed):
    result = {}
    rng = random.Random(2)
    for metric in ("medianMs", "p95Ms", "p99Ms"):
        values = [row[metric] for row in per_seed.values() if row[metric] is not None]
        if len(values) < 2:
            result[metric] = None
            continue
        draws = [fmean(rng.choices(values, k=len(values))) for _ in range(10_000)]
        result[metric] = [percentile(draws, 2.5), percentile(draws, 97.5)]
    return result


def analyze_records(records, *, policy_manifest=None, policy_manifest_bytes=None,
                    expected_seeds=30, allow_partial=False, producer_validation=None, protocol="full"):
    if protocol not in PROTOCOLS:
        raise ValueError(f"unknown E2 protocol {protocol!r}")
    runs = [row for row in records if row.get("kind") == "run"]
    if len(runs) != 1 or not records or records[0].get("kind") != "run":
        raise ValueError("exactly one leading run record is required")
    run = runs[0]
    if run.get("protocolVersion") != 2 or run.get("policyVersion") != 2:
        raise ValueError("historical runs are not policy-v2 evidence")
    validation_kind = run.get("validationKind", "formal")
    if validation_kind not in ("formal", "local-smoke"):
        raise ValueError("unknown E2 validation kind")
    local_smoke = validation_kind == "local-smoke"
    if local_smoke and not allow_partial:
        raise ValueError("local E2 smoke is never formal evidence; use --allow-partial")
    run_id = integer(run, "runId")
    if any(row.get("runId") != run_id for row in records):
        raise ValueError("records have missing or mixed run IDs")
    seeds = integer(run, "seeds")
    if not seeds:
        raise ValueError("run must declare at least one seed")
    expected = set(range(1, seeds + 1))
    reasons = []
    if not local_smoke and run.get("prover") != "cuda":
        reasons.append("formal E2 requires the CUDA prover")
    if local_smoke:
        reasons.append("local-smoke cannot be formal evidence")
        if seeds != 1 or run.get("prover") != "cpu" or run.get("mode") != "accelerated-pilot":
            reasons.append("local smoke requires one seed, CPU prover and accelerated pilot mode")
    for field in ("lambdaEventsPerMin", "durationMin"):
        if not isinstance(run.get(field), (int, float)) or not math.isfinite(run[field]) or run[field] <= 0:
            raise ValueError(f"invalid {field}")
    if run.get("mode") != "poisson-paced":
        reasons.append("accelerated/pilot pacing")
    producer_mode = run.get("producerMode")
    if producer_mode not in (None, "event-concurrent-v2"):
        raise ValueError("unknown producer mode")
    producer_validated = None
    if producer_validation is not None:
        if local_smoke or producer_mode != "event-concurrent-v2":
            raise ValueError("producer validation applies only to formal concurrent-producer runs")
        producer_validated = validate_producer_pilot(producer_validation, run)
    elif producer_mode == "event-concurrent-v2":
        reasons.append(CONCURRENT_REASON)
    pacing_limit = run.get("pacingMaxLagMs")
    if not local_smoke and run.get("mode") == "poisson-paced":
        if (type(pacing_limit) is not int or pacing_limit < 0
                or pacing_limit >= run.get("durationMin", 0) * 60_000
                or policy_manifest is None or policy_manifest.get("pacingMaxLagMs") != pacing_limit):
            reasons.append("pacing lag limit missing or differs from trusted manifest")
    if run["lambdaEventsPerMin"] != 480 or run["durationMin"] != 60 or seeds != 30 or seeds != expected_seeds:
        reasons.append(WORKLOAD_REASON)
    if not re.fullmatch(r"[0-9a-f]{40}", str(run.get("sourceRevision", ""))) or run.get("sourceDirty") is not False:
        reasons.append("source revision is missing or checkout is dirty/unreported")
    preflight=run.get("preflight")
    if preflight is None:
        reasons.append("read-only compute-host topology/hardware preflight is missing")
    else:
        validate_preflight_record(preflight, allow_local=local_smoke)
        if preflight.get("validationKind", "formal") != validation_kind:
            raise ValueError("run and preflight validation kinds differ")
        if preflight["sourceRevision"]!=run.get("sourceRevision") or preflight["computeHost"]!=run.get("computeHost") or preflight["software"]["sp1_version"]!=run.get("sp1SdkVersion"):
            raise ValueError("run binary source/host/SP1 differs from preflight provenance")
        encoded=json.dumps(preflight,separators=(",",":"),sort_keys=True,ensure_ascii=False).encode()
        if hashlib.sha256(encoded).hexdigest()!=run.get("preflightRecordSHA256"):
            raise ValueError("E2 header preflight record digest does not match its metadata")
    if policy_manifest is None or policy_manifest_bytes is None:
        reasons.append("trusted policy manifest was not supplied for independent accounting")
    else:
        if hashlib.sha256(policy_manifest_bytes).hexdigest() != run.get("registry_manifest_sha256"):
            raise ValueError("raw run does not match the supplied trusted policy manifest digest")
        if policy_manifest.get("protocolVersion") != 2 or policy_manifest.get("runId") != run_id:
            raise ValueError("trusted manifest protocol or run ID mismatch")
        if policy_manifest.get("producerMode") != producer_mode:
            raise ValueError("producer mode differs from trusted manifest")
        if (policy_manifest.get("sourceRevision") != run.get("sourceRevision")
                or policy_manifest.get("sourceDirty") is not False
                or policy_manifest.get("validationKind", "formal") != validation_kind):
            raise ValueError("trusted manifest source revision or validation kind differs from run")
        for field in ("lambdaEventsPerMin", "durationMin", "seeds"):
            if policy_manifest.get(field) != run.get(field):
                raise ValueError("run workload differs from the trusted manifest")
        if policy_manifest.get("acceptedPolicies") != run.get("acceptedPolicies"):
            raise ValueError("run accepted policies differ from the trusted manifest")
        setup = [row for row in records if row.get("kind") == "setup"]
        failed_setup = (allow_partial and not setup and records[-1].get('kind') == 'summary'
                        and records[-1].get('status') == 'failed' and records[-1].get('failureStage') == 'setup')
        if failed_setup:
            reasons.append('setup failed before program key could be verified')
        elif len(setup) != 1 or setup[0].get("policyProgramVKey") != policy_manifest.get("leafProgramVKey", policy_manifest.get("programVKey")):
            raise ValueError("run program key differs from the trusted manifest")
    plans, terminals, registries, lots = {}, {}, {}, {seed: [] for seed in expected}
    seen_lots, seen_transactions = set(), set()
    summaries = []
    for row in records:
        kind = row.get("kind")
        if kind in ("seed_plan", "seed_terminal", "registry", "lot"):
            seed = integer(row, "seed")
            if seed not in expected:
                raise ValueError("record seed is outside declared run seeds")
            if kind in ("seed_plan", "seed_terminal", "registry"):
                target = {"seed_plan": plans, "seed_terminal": terminals, "registry": registries}[kind]
                if seed in target:
                    raise ValueError(f"duplicate {kind} for seed {seed}")
                target[seed] = row
            else:
                lot_id = integer(row, "lotId")
                if lot_id in seen_lots:
                    raise ValueError("lot IDs repeat across this workload's seed snapshots")
                seen_lots.add(lot_id)
                if not 8 <= integer(row, "eventCount") <= 64:
                    raise ValueError("lot event count outside policy range")
                if row.get("status") not in ("ok", "failed", "not_offered"):
                    raise ValueError("unknown lot terminal status")
                if row["status"] == "ok":
                    value = row.get("fabricAcknowledgementToReceiptMs")
                    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
                        raise ValueError("successful lot must have finite nonnegative latency")
                    if row.get("protocolVersion") != 2 or row.get("verificationKind") != "sp1-groth16" or row.get("policyValid") is not True:
                        raise ValueError("successful lot lacks policy-v2 real-proof receipt metadata")
                    if row.get("fabricReadback") is not True:
                        raise ValueError("successful lot lacks exact Fabric ledger readback evidence")
                    if not HEX32.fullmatch(str(row.get("transactionHash", ""))):
                        raise ValueError("successful lot is missing its mined transaction hash")
                    if not re.fullmatch(r"[0-9]+", str(row.get("gasUsed", ""))):
                        raise ValueError("successful lot is missing numeric gas usage")
                    receipt = row.get("receipt")
                    if (not isinstance(receipt, dict) or type(receipt.get("status")) is not int
                            or receipt["status"] != 1 or any(receipt.get(key) != row.get(key) for key in (
                                "protocolVersion", "verificationKind", "policyValid", "transactionHash",
                                "gasUsed", "certificateRoot", "polygonCommitment"))):
                        raise ValueError("successful lot receipt is missing or contradicts its record")
                    transaction = row["transactionHash"].lower()
                    if transaction in seen_transactions:
                        raise ValueError("anchor transaction hash repeats across lots")
                    seen_transactions.add(transaction)
                    pair = {key: row.get(key) for key in ("certificateRoot", "polygonCommitment")}
                    if pair not in run.get("acceptedPolicies", []):
                        raise ValueError("receipt policy pair outside trusted run configuration")
                elif not row.get("failureStage") or not row.get("error"):
                    raise ValueError("unsuccessful lot must preserve failure stage and reason")
                lots[seed].append(row)
        elif kind == "summary":
            summaries.append(row)
        elif kind not in ("run", "setup"):
            raise ValueError(f"unknown record kind {kind}")
    if len(summaries) != 1 or records[-1].get("kind") != "summary":
        reasons.append("missing final run summary (truncated run)")
    elif summaries[0].get("status") != "complete":
        reasons.append("run summary reports incomplete workload")
    configured_seeds = {}
    if policy_manifest is not None:
        for configured in policy_manifest.get("workloadSeeds", []):
            seed = integer(configured, "seed")
            if seed in configured_seeds:
                raise ValueError("trusted manifest repeats workload seed")
            configured_seeds[seed] = configured
        if set(configured_seeds) != expected:
            raise ValueError("trusted manifest does not cover the declared workload seeds")
    per_seed = {}
    for seed in sorted(expected):
        plan, terminal, rows = plans.get(seed), terminals.get(seed), lots[seed]
        setup_failed = (plan is None and terminal is not None and terminal.get('status') == 'failed'
                        and len(summaries) == 1 and summaries[0].get('failureStage') == 'setup'
                        and integer(terminal, 'scheduledLots') == 0 and integer(terminal, 'scheduledEvents') == 0)
        if plan is None:
            reasons.append(f"seed {seed}: missing workload plan")
            if terminal is not None and policy_manifest is not None and not setup_failed:
                if any(integer(terminal, field) != integer(configured_seeds[seed], field)
                       for field in ('scheduledLots', 'scheduledEvents')):
                    raise ValueError(f'seed {seed}: terminal differs from trusted workload schedule')
            source = configured_seeds.get(seed) if setup_failed else (terminal if terminal is not None else configured_seeds.get(seed))
            scheduled_lots = integer(source, "scheduledLots") if source is not None else None
            scheduled_events = integer(source, "scheduledEvents") if source is not None else None
        else:
            scheduled_lots, scheduled_events = integer(plan, "scheduledLots"), integer(plan, "scheduledEvents")
            if local_smoke:
                if not 8 <= scheduled_events <= 16 or scheduled_lots < 1:
                    reasons.append(f"seed {seed}: local event cap or complete-lot requirement failed")
            else:
                if not 0.95 * run["lambdaEventsPerMin"] * run["durationMin"] <= scheduled_events <= 1.05 * run["lambdaEventsPerMin"] * run["durationMin"]:
                    reasons.append(f"seed {seed}: offered plan volume is not plausible for the full Poisson workload")
                if plan.get("lastScheduledAtMs", 0) < run["durationMin"] * 60_000 * 0.95:
                    reasons.append(f"seed {seed}: schedule ends before the declared workload horizon")
            if policy_manifest is not None:
                for field in ("scheduledLots", "scheduledEvents", "scheduleSha256", "lastScheduledAtMs"):
                    if configured_seeds[seed].get(field) != plan.get(field):
                        raise ValueError("run workload plan differs from trusted prebuilt schedule")
        observed_events = sum(row["eventCount"] for row in rows)
        if ((scheduled_lots is not None and len(rows) > scheduled_lots)
                or (scheduled_events is not None and observed_events > scheduled_events)):
            raise ValueError(f"seed {seed}: observed lots or events exceed the scheduled workload")
        if len(rows) != scheduled_lots or observed_events != scheduled_events:
            reasons.append(f"seed {seed}: some scheduled lots/events have no terminal row")
        if terminal is None:
            reasons.append(f"seed {seed}: missing seed terminal")
        else:
            for field, actual in (("scheduledLots", 0 if setup_failed else scheduled_lots), ("scheduledEvents", 0 if setup_failed else scheduled_events),
                                  ("anchoredLots", sum(row["status"] == "ok" for row in rows)),
                                  ("anchoredEvents", sum(row["eventCount"] for row in rows if row["status"] == "ok")),
                                  ("saturatedLots", sum(row.get("failureStage") == "queue_saturated" for row in rows))):
                if integer(terminal, field) != actual:
                    raise ValueError(f"seed {seed}: terminal {field} contradicts lot accounting")
            for chain in (("scheduledLots", "offeredLots", "committedLots", "readbackLots", "queuedLots", "receivedLots", "provedLots", "anchoredLots"),
                          ("scheduledEvents", "offeredEvents", "committedEvents", "readbackEvents", "provedEvents", "anchoredEvents")):
                counts = [integer(terminal, key) for key in chain]
                if any(a < b for a, b in zip(counts, counts[1:])):
                    raise ValueError("terminal progress counters are not monotonic")
            if terminal.get("status") != "complete" or terminal.get("failure") or any(row["status"] != "ok" for row in rows):
                reasons.append(f"seed {seed}: failed, saturated or incomplete lots")
            if terminal.get("offeredEvents") != scheduled_events or terminal.get("offeredLots") != scheduled_lots:
                reasons.append(f"seed {seed}: full planned workload was not offered")
            capacity = run.get("queueCapacity")
            if type(capacity) is not int or capacity <= 0 or integer(terminal, "maxQueueDepth") > capacity:
                raise ValueError("bounded queue depth exceeds configured capacity")
            producer_duration = terminal.get("producerDurationSec")
            if not isinstance(producer_duration, (int, float)) or not math.isfinite(producer_duration) or producer_duration < 0:
                raise ValueError("seed terminal needs actual producer duration")
            if not local_smoke and producer_duration * 1000 < (plan.get("lastScheduledAtMs", 0) if plan else 0):
                reasons.append(f"seed {seed}: actual producer pacing stopped before the scheduled horizon")
            if not local_smoke and run.get("mode") == "poisson-paced":
                last_offer = terminal.get("lastOfferedAtMs")
                if type(last_offer) is not int or last_offer < 0 or last_offer >= run["durationMin"] * 60_000:
                    reasons.append(f"seed {seed}: actual offer pacing is missing or exceeds the workload horizon")
        if seed not in registries:
            reasons.append(f"seed {seed}: missing prebuilt registry record")
        elif policy_manifest is not None:
            pair = {key: registries[seed].get(key) for key in ("certificateRoot", "polygonCommitment")}
            if pair != configured_seeds[seed].get("policy"):
                raise ValueError("run registry differs from trusted workload policy")
        per_seed[str(seed)] = summarize(rows, scheduled_lots, scheduled_events, terminal)
        if not local_smoke and run.get("mode") == "poisson-paced" and (terminal is None or "offeredTimingMs" not in terminal):
            reasons.append(f"seed {seed}: actual offer pacing trace missing")
        if terminal is not None and "offeredTimingMs" in terminal:
            trace = terminal["offeredTimingMs"]
            if (not isinstance(trace, list) or len(trace) != terminal["offeredEvents"]
                    or any(not isinstance(pair, list) or len(pair) != 3
                           or any(type(v) is not int or v < 0 for v in pair) for pair in trace)
                    or any(a[0] > b[0] or a[1] > b[1]
                           or (a[2] > b[2] and (producer_mode is None or a[0] == b[0]))
                           for a, b in zip(trace, trace[1:]))
                    or (trace and terminal.get("lastOfferedAtMs") != max(row[2] for row in trace))):
                raise ValueError(f"seed {seed}: invalid offer timing trace")
            if plan is not None and len(trace) == scheduled_events:
                schedule = []
                for ordinal, scheduled, _ in trace:
                    if not schedule or schedule[-1]["ordinal"] != ordinal:
                        schedule.append({"ordinal": ordinal, "ingestAtMs": []})
                    schedule[-1]["ingestAtMs"].append(scheduled)
                digest = hashlib.sha256(json.dumps(schedule, separators=(",", ":"), sort_keys=True).encode()).hexdigest()
                if digest != plan.get("scheduleSha256"):
                    raise ValueError(f"seed {seed}: offer timing differs from trusted schedule")
                if len(rows) == scheduled_lots:
                    expected_lots = {run_id * 1_000_000_000 + seed * 1_000_000 + item["ordinal"]: len(item["ingestAtMs"]) for item in schedule}
                    if {row["lotId"]: row["eventCount"] for row in rows} != expected_lots:
                        raise ValueError(f"seed {seed}: lot records differ from trusted schedule")
            lags = [actual - scheduled for _, scheduled, actual in trace]
            per_seed[str(seed)]["pacing"] = {
                "offers": len(trace), "maxOfferLagMs": max(lags) if lags else None,
                "earlyOffers": sum(lag < 0 for lag in lags),
            }
            if not local_smoke and run.get("mode") == "poisson-paced":
                if not lags or min(lags) < 0 or (type(pacing_limit) is int and max(lags) > pacing_limit):
                    reasons.append(f"seed {seed}: actual offer pacing exceeds its declared limit")
    saturation_reasons = {"run summary reports incomplete workload"} | {
        f"seed {seed}: failed, saturated or incomplete lots" for seed in expected
    }
    saturation_accounting_complete = (
        not local_smoke and bool(set(reasons) - {CONCURRENT_REASON, WORKLOAD_REASON})
        and set(reasons) - {CONCURRENT_REASON, WORKLOAD_REASON} <= saturation_reasons
        and len(summaries) == 1 and summaries[0].get("status") == "partial"
        and sum(row.get("failureStage") == "queue_saturated" for group in lots.values() for row in group) > 0
        and all(
            terminals[seed].get("failure") is None
            and terminals[seed].get("status") == ("partial" if terminals[seed]["saturatedLots"] else "complete")
            and all(row["status"] == "ok" or (row["status"] == "failed" and row.get("failureStage") == "queue_saturated") for row in lots[seed])
            and terminals[seed]["committedLots"] == terminals[seed]["readbackLots"] == terminals[seed]["scheduledLots"]
            and terminals[seed]["committedEvents"] == terminals[seed]["readbackEvents"] == terminals[seed]["scheduledEvents"]
            and terminals[seed]["queuedLots"] + terminals[seed]["saturatedLots"] == terminals[seed]["scheduledLots"]
            and terminals[seed]["queuedLots"] == terminals[seed]["receivedLots"] == terminals[seed]["provedLots"] == terminals[seed]["anchoredLots"]
            and terminals[seed]["provedEvents"] == terminals[seed]["anchoredEvents"]
            for seed in expected if seed in terminals
        ) and set(terminals) == expected
    )
    saturation_findings = []
    if protocol == "measured-saturation" and saturation_accounting_complete and set(reasons) <= saturation_reasons:
        saturation_findings, reasons = reasons, []
    if reasons and not allow_partial:
        raise ValueError("not formal E2 evidence: " + "; ".join(reasons[:4]) + "; use --allow-partial for an explicitly nonformal report")
    all_rows = [row for group in lots.values() for row in group]
    local_exempt = {"local-smoke cannot be formal evidence", "accelerated/pilot pacing",
                    WORKLOAD_REASON}
    local_complete = local_smoke and not any(reason not in local_exempt for reason in reasons)
    return {
        "experiment": "E2 real Fabric acknowledgement to Anvil receipt", "protocolVersion": 2,
        "validationKind": validation_kind, "formalComplete": not reasons,
        "saturationAccountingComplete": saturation_accounting_complete,
        "localComplete": local_complete,
        "evidenceClass": ("local-smoke" if local_complete else "local-smoke-incomplete") if local_smoke else (
            "nonformal-partial" if reasons else "formal-saturated" if saturation_findings else "formal"),
        "protocol": protocol,
        "protocolAmendment": SATURATION_AMENDMENT if saturation_findings else None,
        "saturationFindings": saturation_findings,
        "nonformalReasons": reasons, "run": run, "producerValidation": producer_validated,
        "aggregate": summarize(all_rows,
            sum(row["scheduledLots"] for row in per_seed.values()) if all(row["scheduledLots"] is not None for row in per_seed.values()) else None,
            sum(row["scheduledEvents"] for row in per_seed.values()) if all(row["scheduledEvents"] is not None for row in per_seed.values()) else None),
        "anchoredLotsPerMin": (sum(len([r for r in group if r.get("status") == "ok"]) for group in lots.values())
                               / (len(lots) * run["durationMin"])) if lots and isinstance(run.get("durationMin"), (int, float)) and run["durationMin"] > 0 else None,
        "anchoredLotsPerMinBasis": "anchored lots per seed divided by the declared offer horizon (durationMin), averaged over seeds",
        "perSeed": per_seed, "seedStatisticCI95Ms": seed_confidence_intervals(per_seed),
        "confidenceIntervalMethod": "10000 percentile bootstrap samples of seeds, mean of each per-seed statistic, deterministic seed 2; missing-latency seeds excluded only from latency CI",
        "verificationBoundary": "accounting and trusted manifest metadata; runner verifies SP1/Anvil receipts, analyzer does not re-query the chain",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--policy-manifest", type=Path)
    parser.add_argument("--expected-seeds", type=int, default=30)
    parser.add_argument("--allow-partial", action="store_true")
    parser.add_argument("--protocol", choices=PROTOCOLS, default="full",
                        help="measured-saturation: declared amendment accepting completely accounted prover saturation")
    parser.add_argument("--producer-validation", type=Path,
                        help="Reviewed same-source paced GPU pilot report validating the concurrent producer")
    parser.add_argument("--allow-accelerated", action="store_true", help="Compatibility alias for explicit nonformal pilot analysis")
    args = parser.parse_args()
    if args.out.resolve().is_relative_to(REPO) or args.out.exists():
        parser.error("--out must be a new file outside Git")
    raw_manifest = args.policy_manifest.read_bytes() if args.policy_manifest else None
    try:
        records = [json.loads(line) for line in args.raw.read_text().splitlines() if line.strip()]
        result = analyze_records(records, policy_manifest=json.loads(raw_manifest) if raw_manifest else None,
                                 policy_manifest_bytes=raw_manifest, expected_seeds=args.expected_seeds,
                                 allow_partial=args.allow_partial or args.allow_accelerated,
                                 producer_validation=json.loads(args.producer_validation.read_text())
                                 if args.producer_validation else None,
                                 protocol=args.protocol)
    except (ValueError, KeyError, TypeError) as error:
        parser.error(str(error))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x") as output:
        output.write(json.dumps(result, indent=2, allow_nan=False) + "\n")


if __name__ == "__main__":
    main()
