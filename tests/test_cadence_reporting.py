"""Reporting, cleanup, and sampling-count invariants for the cadence fixture."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from bridge.mac_local.runner import Runner
from dependency_fixture import _finalize, _require_cycles, run_case


class CadenceReporting(unittest.TestCase):
    def test_success_finalizes_once(self):
        events = []
        with _finalize(lambda: events.append('closed')):
            events.append('ran')
        self.assertEqual(events, ['ran', 'closed'])

    def test_same_exception_from_two_operations_records_both(self):
        error = RuntimeError('repeated')
        def fail():
            raise error
        with self.assertRaises(ExceptionGroup) as caught:
            with _finalize(fail):
                fail()
        self.assertEqual(caught.exception.exceptions, (error, error))

    def test_distinct_run_report_and_close_failures_keep_order(self):
        run, report, close = (RuntimeError(name) for name in ('run', 'report', 'close'))
        calls = []
        def fail(name, exception):
            calls.append(name)
            raise exception
        with self.assertRaises(ExceptionGroup) as caught:
            with _finalize(lambda: fail('close', close)):
                with _finalize(lambda: fail('report', report)):
                    fail('run', run)
        first, last = caught.exception.exceptions
        self.assertEqual(first.exceptions, (run, report))
        self.assertIs(last, close)
        self.assertEqual(calls, ['run', 'report', 'close'])

    def test_report_failure_still_closes_and_keeps_original(self):
        error = OSError('report failed')
        events = []
        def report():
            events.append('report')
            raise error
        with self.assertRaises(OSError) as caught:
            with _finalize(lambda: events.append('close')):
                with _finalize(report):
                    events.append('run')
        self.assertIs(caught.exception, error)
        self.assertEqual(events, ['run', 'report', 'close'])

    def test_partial_and_excess_cycles_are_refused(self):
        _require_cycles(12, 12)
        for observed in (0, 11, 13):
            with self.subTest(observed=observed):
                with self.assertRaisesRegex(AssertionError, 'of 12 registered'):
                    _require_cycles(observed, 12)

    @unittest.skipUnless(sys.platform == 'darwin' and sys.prefix != sys.base_prefix,
                         'Installed isolated APFS fixtures required')
    def test_interrupted_serve_preserves_ticks_and_unknown_return_count(self):
        original = Runner.serve
        interrupted = RuntimeError('synthetic interruption after one complete cycle')

        def stop_after_one(runner, *, interval, samples):
            self.assertEqual(samples, 2)
            self.assertEqual(original(runner, interval=interval, samples=1), 1)
            raise interrupted

        with tempfile.TemporaryDirectory(prefix='cadence-report-') as tmp:
            with patch.object(Runner, 'serve', stop_after_one):
                with self.assertRaises(RuntimeError) as caught:
                    run_case(tmp, case='interrupted', cycles=2)
            self.assertIs(caught.exception, interrupted)
            report = json.loads((Path(tmp) / 'interrupted' / 'result.json').read_bytes())
        self.assertIsNone(report['completed_cycles'])
        self.assertEqual(report['registered_cycles'], 2)
        self.assertEqual(len(report['ticks']), 1)
        self.assertEqual(report['error']['type'], 'RuntimeError')
        self.assertEqual(report['preservation'], {
            'tables_unchanged': True, 'remote_effects_unchanged': True,
            'db_bytes_unchanged': True, 'owned_children': 0,
        })
        self.assertTrue(report['children'])
        self.assertTrue(all(c['returncode'] == 0 and c['stdout_closed'] and c['stderr_closed']
                            for c in report['children']))
