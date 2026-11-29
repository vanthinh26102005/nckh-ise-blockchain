"""Validate E3/E4 actual offers against a trusted prebuilt schedule."""
import hashlib
import json
import re


def validate_offer_trace(trace, schedule_sha256, expected_events, horizon_ms, max_lag_ms):
    if (type(expected_events) is not int or expected_events <= 0
            or type(horizon_ms) is not int or horizon_ms <= 0
            or type(max_lag_ms) is not int or not 0 <= max_lag_ms < horizon_ms
            or not isinstance(schedule_sha256, str) or not re.fullmatch(r'[0-9a-f]{64}', schedule_sha256)):
        raise ValueError('missing or invalid trusted pacing configuration')
    if (not isinstance(trace, list) or len(trace) != expected_events
            or any(not isinstance(row, list) or len(row) != 4
                   or any(type(value) is not int or value < 0 for value in row) for row in trace)):
        raise ValueError('missing or malformed complete offer trace')
    if any((a[0], a[1]) >= (b[0], b[1]) for a, b in zip(trace, trace[1:])):
        raise ValueError('offer trace identities must be unique and ordered')
    if any(a[0] == b[0] and (a[2] > b[2] or a[3] > b[3]) for a, b in zip(trace, trace[1:])):
        raise ValueError('offer order within a leaf is inconsistent')
    schedule = [row[:3] for row in trace]
    if hashlib.sha256(json.dumps(schedule, separators=(',', ':')).encode()).hexdigest() != schedule_sha256:
        raise ValueError('offer trace differs from trusted schedule')
    lags = [actual - due for _, _, due, actual in trace]
    if min(lags) < 0 or max(lags) > max_lag_ms or any(row[3] >= horizon_ms for row in trace):
        raise ValueError('offer pacing exceeds its declared limits or horizon')
    return {'offers': len(trace), 'maxOfferLagMs': max(lags)}


def classify_pacing(measured, trusted, horizon_ms):
    if measured.get('status') != 'ok':
        return
    try:
        validate_offer_trace(measured.get('offerTimingMs'), trusted.get('scheduleSha256'),
                             trusted.get('offeredEvents'), horizon_ms, trusted.get('pacingMaxLagMs'))
    except ValueError as error:
        measured['runnerStatus'] = 'ok'
        measured['status'] = 'censored'
        measured['censor_reason'] = f'pacing validation failed: {error}'
