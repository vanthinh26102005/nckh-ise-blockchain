import copy
import unittest

from policy_test_fixtures import receipt
import e1_native_pilot


class NativeAggregatePilotTests(unittest.TestCase):
    def fixture(self):
        mined = receipt("EpochAggregated", event_count=16)
        mined.update(tamperedAggregateProofRejected=True, tamperedAggregateValuesRejected=True)
        fixture = {key: mined[key] for key in ("epochId", "oldNullifierRoot", "newNullifierRoot",
                   "certificateRoot", "polygonCommitment", "leafVKeyDigest", "aggregateVKeyDigest")}
        fixture.update(vkey=mined["programVKey"], fabricEventsReadback=16, tamperedChildRejected=True,
                       sourceRevision="unknown-dirty-source", formalComplete=False,
                       proof="PRIVATE PROOF", witness="PRIVATE WITNESS",
                       leafProofPhases=[{"preparationMs": 1.0, "sdkProveMs": 2.0, "verifyAndPublicValuesMs": 3.0}] * 2,
                       aggregateProofPhases={"preparationMs": 4.0, "sdkProveMs": 5.0, "verifyAndPublicValuesMs": 6.0})
        return fixture, mined

    def test_public_result_requires_matching_receipt_and_keeps_private_data_out(self):
        fixture, mined = self.fixture()
        result = e1_native_pilot.public_result(fixture, mined)
        self.assertIs(result["sp1AnchorRun"], True)
        self.assertIs(result["formalComplete"], False)
        self.assertEqual(result["aggregateProofPhases"]["sdkProveMs"], 5.0)
        self.assertNotIn("PRIVATE", str(result))
        mismatch = copy.deepcopy(mined)
        mismatch["programVKey"] = "0x" + "ff" * 32
        with self.assertRaisesRegex(ValueError, "programVKey"):
            e1_native_pilot.public_result(fixture, mismatch)

    def test_missing_negative_checks_or_invalid_timings_fail(self):
        for field in ("tamperedAggregateProofRejected", "tamperedAggregateValuesRejected"):
            fixture, mined = self.fixture()
            mined[field] = False
            with self.assertRaises(ValueError):
                e1_native_pilot.public_result(fixture, mined)
        for duration in (float("nan"), -1, 0):
            fixture, mined = self.fixture()
            fixture["aggregateProofPhases"]["sdkProveMs"] = duration
            with self.assertRaises(ValueError):
                e1_native_pilot.public_result(fixture, mined)


if __name__ == "__main__":
    unittest.main()
