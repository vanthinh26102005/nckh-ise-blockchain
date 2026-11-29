import hashlib
import json
import unittest

from e3_e4_pacing import validate_offer_trace, classify_pacing


class PacingTests(unittest.TestCase):
    def setUp(self):
        self.schedule = [[0, 0, 10], [0, 1, 20], [1, 0, 30]]
        self.digest = hashlib.sha256(json.dumps(self.schedule, separators=(',', ':')).encode()).hexdigest()
        self.trace = [[0, 0, 10, 15], [0, 1, 20, 21], [1, 0, 30, 30]]

    def check(self, trace=None, limit=5, horizon=100, expected=3, digest=None):
        return validate_offer_trace(self.trace if trace is None else trace,
                                    self.digest if digest is None else digest, expected, horizon, limit)

    def test_valid_concurrent_offers_are_not_forced_to_global_time_order(self):
        self.assertEqual(self.check()['maxOfferLagMs'], 5)

    def test_missing_duplicate_changed_or_early_offers_fail(self):
        for trace in (self.trace[:-1], [self.trace[0], self.trace[0], self.trace[2]],
                      [[0, 0, 11, 15], *self.trace[1:]],
                      [[0, 0, 10, 9], *self.trace[1:]]):
            with self.subTest(trace=trace), self.assertRaises(ValueError):
                self.check(trace=trace)

    def test_late_horizon_and_invalid_limit_fail(self):
        for options in ({'limit': 4}, {'horizon': 30}, {'limit': True}, {'limit': None}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.check(**options)

    def test_invalid_pacing_is_censored_without_losing_raw_data(self):
        result = {'status': 'ok', 'offerTimingMs': self.trace, 'transactions': [1]}
        trusted = {'scheduleSha256': self.digest, 'offeredEvents': 3, 'pacingMaxLagMs': 4}
        valid = {'status': 'ok', 'offerTimingMs': self.trace}
        classify_pacing(valid, {**trusted, 'pacingMaxLagMs': 5}, 100)
        self.assertEqual(valid['status'], 'ok')
        classify_pacing(result, trusted, 100)
        self.assertEqual(result['status'], 'censored')
        self.assertEqual(result['runnerStatus'], 'ok')
        self.assertIn('pacing', result['censor_reason'])
        self.assertEqual(result['offerTimingMs'], self.trace)
        self.assertEqual(result['transactions'], [1])
        prior = {'status': 'saturated'}
        classify_pacing(prior, trusted, 100)
        self.assertEqual(prior, {'status': 'saturated'})


if __name__ == '__main__':
    unittest.main()
