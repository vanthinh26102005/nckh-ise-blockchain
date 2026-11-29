import copy
import unittest

from policy_manifest import merge


class PolicyManifestMergeTests(unittest.TestCase):
    def test_identical_workloads_deduplicate_but_conflicting_axes_fail(self):
        record = {'protocolVersion': 2, 'sourceRevision': 'a' * 40, **{key: '0x' + 'ab' * 32 for key in (
            'leafProgramVKey', 'aggregateProgramVKey', 'leafVKeyDigest', 'aggregateVKeyDigest',
            'certificateRoot', 'polygonCommitment')},
            'workloads': [{'seed': 1, 'np': 125, 'shipment': 64, 'epoch_s': 60,
                           'epochs': 4, 'digest': '0x' + '01' * 32}]}
        duplicate = copy.deepcopy(record)
        self.assertEqual(len(merge([record, duplicate])['workloads']), 1)
        duplicate['workloads'][0]['digest'] = '0x' + '02' * 32
        with self.assertRaisesRegex(ValueError, 'conflicting workload'):
            merge([record, duplicate])

    def test_snapshots_from_different_revisions_cannot_be_merged(self):
        record = {'protocolVersion': 2, 'sourceRevision': 'a' * 40, **{key: '0x' + 'ab' * 32 for key in (
            'leafProgramVKey', 'aggregateProgramVKey', 'leafVKeyDigest', 'aggregateVKeyDigest',
            'certificateRoot', 'polygonCommitment')}}
        other = {**record, 'sourceRevision': 'b' * 40}
        with self.assertRaisesRegex(ValueError, 'source revision'):
            merge([record, other])
        self.assertEqual(merge([record])['sourceRevision'], 'a' * 40)


if __name__ == '__main__':
    unittest.main()
