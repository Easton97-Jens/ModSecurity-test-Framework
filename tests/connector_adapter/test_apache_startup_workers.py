"""Bounded initial Apache privilege-drop observations; no host or real waits."""
from contextlib import contextmanager
from types import SimpleNamespace
import unittest
from unittest import mock

from connector_native_tests import apache_native as native
from connector_native_tests import apache_startup as startup


class Clock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


def workers(count=2, *, root=False):
    return [{"pid": 201 + index, "Uid": [0 if root else 65534] * 4,
             "Gid": [0 if root else 65534] * 4, "thread_ids": [201 + index, 301 + index]}
            for index in range(count)]


class ApacheStartupWorkerTests(unittest.TestCase):
    @contextmanager
    def observation(self, *, samples=None, sample=None, poll=None, response=None):
        clock = Clock()
        process = SimpleNamespace(pid=123, poll=mock.Mock(return_value=None))
        if poll is not None:
            process.poll.side_effect = poll
        request = mock.Mock(return_value={"status": 200, "body": b"ordinary-response\n"})
        if response is not None:
            request.side_effect = response
        failures = []

        def strict(*args):
            try:
                return native.verified_workers(*args)
            except native.NativeLaneError as error:
                failures.append(error)
                raise

        verify = mock.Mock(side_effect=strict)
        arguments = {"side_effect": samples} if samples is not None else {"return_value": workers() if sample is None else sample}
        with mock.patch.object(native, "observe_workers", **arguments) as observed, \
                mock.patch.object(startup.time, "monotonic", side_effect=lambda: clock.now), \
                mock.patch.object(startup.time, "sleep", side_effect=clock.sleep):
            yield SimpleNamespace(clock=clock, process=process, request=request, verify=verify,
                                  observed=observed, failures=failures,
                                  run=lambda: startup.readiness_workers(process, 4567, 65534, 65534,
                                      request=request, verified_workers=verify))

    def test_existing_ready_workers_pass_one_original_http_request(self):
        with self.observation() as run:
            result, actual = run.run()
            self.assertEqual(result["status"], 200)
            self.assertEqual(actual, workers())
            run.request.assert_called_once_with(4567)
            run.verify.assert_called_once_with(123, 65534, 65534)
            self.assertEqual(run.clock.sleeps, [])

    def test_root_to_expected_transition_keeps_exactly_one_readiness_http(self):
        initial = workers()
        initial[0].update(Uid=[0] * 4, Gid=[0] * 4)
        with self.observation(samples=[initial, workers()]) as run:
            result, actual = run.run()
            self.assertEqual(result["status"], 200)
            self.assertEqual(actual, workers())
            self.assertEqual(run.verify.call_count, 2)
            run.request.assert_called_once_with(4567)
            self.assertEqual(run.clock.sleeps, [0.05])

    def test_fewer_workers_can_finish_startup_without_extra_http(self):
        with self.observation(samples=[[], workers(1, root=True), workers()]) as run:
            _, actual = run.run()
            self.assertEqual(actual, workers())
            self.assertEqual(run.verify.call_count, 3)
            run.request.assert_called_once_with(4567)
            self.assertEqual(run.clock.sleeps, [0.05, 0.05])

    def test_partial_expected_privilege_drop_can_complete(self):
        initial = workers()
        initial[0].update(Uid=[0, 65534, 65534, 65534], Gid=[0, 0, 65534, 65534])
        with self.observation(samples=[initial, workers()]) as run:
            self.assertEqual(run.run()[1], workers())
            run.request.assert_called_once_with(4567)
            self.assertEqual(run.verify.call_count, 2)

    def test_permanent_root_times_out_with_actual_last_mismatch(self):
        def sample(_master):
            result = workers(root=True)
            result[0]["pid"] = 1000 + run.observed.call_count
            result[0]["thread_ids"] = [result[0]["pid"], result[0]["pid"] + 100]
            return result

        with self.observation() as run:
            run.observed.side_effect = sample
            with self.assertRaises(native.NativeLaneError) as caught:
                run.run()
            self.assertGreater(run.verify.call_count, 1)
            self.assertIs(caught.exception, run.failures[-1])
            detail = caught.exception._apache_worker_failure
            self.assertEqual(detail["code"], "worker_process_credentials_mismatch")
            self.assertEqual(detail["workers"][0]["pid"], 1000 + run.observed.call_count)
            self.assertEqual(detail["workers"][0]["Uid"], [0] * 4)
            self.assertLessEqual(run.clock.now, 8.000001)
            self.assertGreaterEqual(run.clock.now, 8)
            run.request.assert_called_once_with(4567)

    def test_worker_wait_uses_remaining_readiness_deadline(self):
        with self.observation(sample=workers(root=True)) as run:
            def delayed_response(_port):
                run.clock.now = 7.95
                return {"status": 200}
            run.request.side_effect = delayed_response
            with self.assertRaises(native.NativeLaneError):
                run.run()
            self.assertGreater(run.clock.now, 7.95)
            self.assertLessEqual(run.clock.now, 8.000001)
            run.request.assert_called_once_with(4567)

    def test_unknown_or_incomplete_credentials_fail_without_retry(self):
        for field, value in (("Uid", [1234] * 4), ("Gid", [1234] * 4),
                             ("Uid", [0] * 3), ("Gid", [])):
            bad = workers()
            bad[0][field] = value
            with self.subTest(field=field, value=value), self.observation(sample=bad) as run:
                with self.assertRaises(native.NativeLaneError) as caught:
                    run.run()
                self.assertIs(caught.exception, run.failures[-1])
                self.assertEqual(caught.exception._apache_worker_failure["code"], "worker_process_credentials_mismatch")
                run.verify.assert_called_once_with(123, 65534, 65534)
                self.assertEqual(run.clock.sleeps, [])

    def test_more_than_two_workers_fail_without_retry(self):
        with self.observation(sample=workers(3)) as run:
            with self.assertRaises(native.NativeLaneError) as caught:
                run.run()
            self.assertEqual(caught.exception._apache_worker_failure["worker_count"], 3)
            run.verify.assert_called_once_with(123, 65534, 65534)
            self.assertEqual(run.clock.sleeps, [])

    def test_escaped_group_and_thread_mismatch_fail_without_retry(self):
        for code in ("worker_process_group_mismatch", "worker_thread_credentials_mismatch"):
            error = native._worker_error(code, 123, workers=workers(root=True))
            with self.subTest(code=code), self.observation(samples=error) as run:
                with self.assertRaises(native.NativeLaneError) as caught:
                    run.run()
                self.assertIs(caught.exception, error)
                run.verify.assert_called_once_with(123, 65534, 65534)
                self.assertEqual(run.clock.sleeps, [])

    def test_arbitrary_worker_error_fails_without_retry(self):
        error = native.NativeLaneError("unrelated observation failure")
        with self.observation(samples=error) as run:
            with self.assertRaises(native.NativeLaneError) as caught:
                run.run()
            self.assertIs(caught.exception, error)
            run.verify.assert_called_once_with(123, 65534, 65534)
            self.assertEqual(run.clock.sleeps, [])

    def test_dead_master_before_http_fails_without_observation(self):
        with self.observation(poll=[17]) as run:
            with self.assertRaisesRegex(native.NativeLaneError, "Apache exited before readiness"):
                run.run()
            run.request.assert_not_called()
            run.verify.assert_not_called()

    def test_master_death_during_worker_startup_is_not_retried(self):
        with self.observation(sample=workers(root=True), poll=[None, None, 17]) as run:
            with self.assertRaisesRegex(native.NativeLaneError, "Apache exited before readiness"):
                run.run()
            run.request.assert_called_once_with(4567)
            self.assertEqual(run.verify.call_count, 1)

    def test_unexpected_readiness_status_still_fails_immediately(self):
        with self.observation(response=lambda _port: {"status": 503}) as run:
            with self.assertRaisesRegex(native.NativeLaneError, "unexpected status"):
                run.run()
            run.request.assert_called_once_with(4567)
            run.verify.assert_not_called()
            self.assertEqual(run.clock.sleeps, [])

    def test_existing_network_readiness_retry_stays_bounded(self):
        with self.observation(response=[OSError("not listening yet"), {"status": 200}]) as run:
            self.assertEqual(run.run()[1], workers())
            self.assertEqual(run.request.call_count, 2)
            run.verify.assert_called_once_with(123, 65534, 65534)
            self.assertEqual(run.clock.sleeps, [0.05])


if __name__ == "__main__":
    unittest.main()
