"""Deterministic recorder-event regressions; no PostgreSQL or application calls."""
import io
import unittest
from unittest.mock import patch

from tools.test_hosted_postgres import EvidenceResult


class PostgreSQLEvidenceTimingTests(unittest.TestCase):
    def _run_flow(self, flow, monotonic_values, *, remove_start=False):
        active = []
        samples = iter(range(32))

        def sample():
            tick = next(samples)
            return {
                'wall': 1000.0 + tick,
                'process_cpu': 100.0 + tick / 4,
                'utc': '2026-12-03T00:00:%02d+00:00' % tick,
                'errors': {},
            }

        def make_result(*args, **kwargs):
            result = EvidenceResult(*args, **kwargs)
            active.append(result)
            return result

        class Scenario(unittest.TestCase):
            def test_owned(case):
                if remove_start:
                    active[0].times.pop(case.id())
                flow(case)

        case = Scenario('test_owned')
        suite = unittest.TestSuite([case])
        with patch('tools.test_hosted_postgres.time.monotonic',
                   side_effect=monotonic_values) as monotonic, \
             patch.object(EvidenceResult, '_clock_sample', side_effect=sample):
            result = unittest.TextTestRunner(
                stream=io.StringIO(), resultclass=make_result, verbosity=0).run(suite)
            self.assertEqual(monotonic.call_count, len(monotonic_values))
        self.assertIs(result, active[0])
        self.assertEqual(result.testsRun, 1)
        self.assertEqual(result.started_ids, [case.id()])
        return result, case.id()

    def _unowned_callback_row(self, *, completed):
        class Owner(unittest.TestCase):
            def runTest(case):
                pass

        owner = Owner()
        callback_owner = owner if completed else Owner()
        result = EvidenceResult(io.StringIO(), True, 0)
        samples = iter(range(3))

        def sample():
            tick = next(samples)
            return {
                'wall': 1000.0 + tick,
                'process_cpu': 100.0 + tick / 4,
                'utc': '2026-12-03T00:00:%02d+00:00' % tick,
                'errors': {},
            }

        self.assertEqual(callback_owner.id(), owner.id())
        if not completed:
            self.assertIsNot(callback_owner, owner)
        with patch('tools.test_hosted_postgres.time.monotonic',
                   side_effect=[10.0, 12.0]) as monotonic, \
             patch.object(EvidenceResult, '_clock_sample', side_effect=sample):
            result.startTest(owner)
            if completed:
                result.stopTest(owner)
                result.record(callback_owner, 'passed')
            else:
                try:
                    result.record(callback_owner, 'passed', parent=callback_owner)
                finally:
                    result.stopTest(owner)
            self.assertEqual(monotonic.call_count, 2)
        self.assertEqual(result.times[owner.id()], 10.0)
        self.assertEqual(result.testsRun, 1)
        self.assertEqual(result.started_ids, [owner.id()])
        self.assertTrue(result.wasSuccessful())
        self.assertEqual(len(result.results), 1)
        return result.results[0]

    def test_top_level_success_uses_owned_start_and_one_end_sample(self):
        result, owner = self._run_flow(lambda case: None, [10.0, 13.25])
        self.assertTrue(result.wasSuccessful())
        self.assertEqual(len(result.results), 1)
        row = result.results[0]
        self.assertEqual((row['id'], row['status']), (owner, 'passed'))
        self.assertNotIn('parent_test_id', row)
        self.assertNotIn('detail', row)
        self.assertEqual(row['elapsed_seconds'], 3.25)
        self.assertEqual(row['outcome_elapsed_wall_seconds'], 1.0)
        self.assertEqual(row['full_elapsed_wall_seconds'], 2.0)
        self.assertEqual(row['timing_error_types'], {})
        self.assertEqual(row['timing_anomalies'], [])

    def test_five_failed_subtests_share_parent_start_and_keep_all_error_outcomes(self):
        variants = ('generation', 'revocation', 'pending-notice', 'lease', 'policy')

        def flow(case):
            for variant in variants:
                with case.subTest(changed=variant):
                    raise ValueError('fictional timing regression')

        result, owner = self._run_flow(flow, [10.0, 11.0, 12.0, 13.0, 14.0, 15.0])
        self.assertFalse(result.wasSuccessful())
        self.assertEqual(len(result.errors), 5)
        self.assertEqual(result.failures, [])
        self.assertEqual(result.skipped, [])
        self.assertEqual(len(result.results), 5)
        self.assertEqual(len({row['id'] for row in result.results}), 5)
        for index, row in enumerate(result.results):
            self.assertEqual(row['status'], 'failed_subtest')
            self.assertEqual(row['parent_test_id'], owner)
            self.assertNotEqual(row['id'], owner)
            self.assertIn("changed='%s'" % variants[index], row['id'])
            self.assertIn('ValueError: fictional timing regression', row['detail'])
            self.assertEqual(row['elapsed_seconds'], float(index + 1))
            self.assertEqual(row['outcome_elapsed_wall_seconds'], float(index + 1))
            self.assertEqual(row['full_elapsed_wall_seconds'], 6.0)
            self.assertEqual(row['timing_error_types'], {})
            self.assertEqual(row['timing_anomalies'], [])

    def test_missing_owned_start_is_null_with_typed_diagnostic_not_fabricated_zero(self):
        result, owner = self._run_flow(lambda case: None, [10.0, 12.0],
                                       remove_start=True)
        self.assertTrue(result.wasSuccessful())
        row = result.results[0]
        self.assertEqual((row['id'], row['status']), (owner, 'passed'))
        self.assertIsNone(row['elapsed_seconds'])
        self.assertEqual(row['timing_error_types'],
                         {'elapsed_started': 'MissingInvocationStart'})
        self.assertEqual(row['timing_anomalies'], ['elapsed_monotonic_missing_start'])
        self.assertEqual(row['outcome_elapsed_wall_seconds'], 1.0)
        self.assertEqual(row['full_elapsed_wall_seconds'], 2.0)

        for completed in (True, False):
            with self.subTest(completed=completed):
                unowned = self._unowned_callback_row(completed=completed)
                self.assertEqual(unowned['status'], 'passed')
                self.assertIsNone(unowned['elapsed_seconds'])
                self.assertEqual(unowned['timing_error_types'], {
                    'started': 'MissingInvocationStart',
                    'elapsed_started': 'MissingInvocationStart',
                })
                self.assertEqual(unowned['timing_anomalies'],
                                 ['elapsed_monotonic_missing_start'])
                self.assertIsNone(unowned['started_utc'])
                self.assertIsNone(unowned['outcome_elapsed_wall_seconds'])
                self.assertIsNone(unowned['outcome_elapsed_process_cpu_seconds'])
                self.assertIsNone(unowned['full_elapsed_wall_seconds'])
                self.assertIsNone(unowned['full_elapsed_process_cpu_seconds'])
                self.assertIsNone(unowned['finished_utc'])
                self.assertNotIn('detail', unowned)

    def test_reversed_measurement_is_retained_and_flagged_without_outcome_change(self):
        result, owner = self._run_flow(lambda case: None, [10.0, 9.0])
        self.assertTrue(result.wasSuccessful())
        row = result.results[0]
        self.assertEqual((row['id'], row['status']), (owner, 'passed'))
        self.assertEqual(row['elapsed_seconds'], -1.0)
        self.assertEqual(row['timing_anomalies'], ['elapsed_monotonic_reversed'])
        self.assertEqual(row['timing_error_types'], {})
        self.assertEqual(row['outcome_elapsed_wall_seconds'], 1.0)
        self.assertEqual(row['full_elapsed_wall_seconds'], 2.0)


if __name__ == '__main__':
    unittest.main()
