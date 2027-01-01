"""Apache readiness and initial strict worker observation within one deadline."""
import http.client
import time

from connector_native_tests.native_common import NativeLaneError



def _startup_transition(error, master, uid, gid):
    detail = getattr(error, "_apache_worker_failure", None)
    if not isinstance(detail, dict) or detail.get("master_pid") != master \
            or detail.get("snapshot_available") is not True:
        return False
    count, workers = detail.get("worker_count"), detail.get("workers")
    if type(count) is not int or not 0 <= count <= 2 or not isinstance(workers, list) or len(workers) != count:
        return False
    code = "worker_process_count_mismatch" if count != 2 else "worker_process_credentials_mismatch"
    if detail.get("code") != code:
        return False
    dropping = count < 2
    for worker in workers:
        if not isinstance(worker, dict) or type(worker.get("pid")) is not int or worker["pid"] <= 0 \
                or worker.get("verified_pgid") != master:
            return False
        threads = worker.get("thread_ids")
        if not isinstance(threads, list) or worker["pid"] not in threads \
                or any(type(tid) is not int or tid <= 0 for tid in threads) or len(set(threads)) != len(threads):
            return False
        for key, expected in (("Uid", uid), ("Gid", gid)):
            values = worker.get(key)
            if not isinstance(values, list) or len(values) != 4 \
                    or any(type(value) is not int or value not in {0, expected} for value in values):
                return False
            dropping |= 0 in values
    return dropping


def readiness_workers(process, port, uid, gid, *, request, verified_workers):
    ready = time.monotonic() + 8
    while True:
        if process.poll() is not None:
            raise NativeLaneError("Apache exited before readiness")
        try:
            result = request(port)
            if result["status"] != 200:
                raise NativeLaneError("Apache readiness returned an unexpected status")
            break
        except (OSError, http.client.HTTPException):
            if time.monotonic() > ready:
                raise NativeLaneError("Apache readiness timed out") from None
            time.sleep(0.05)
    last_error = None
    while True:
        if process.poll() is not None:
            raise NativeLaneError("Apache exited before readiness")
        if time.monotonic() >= ready:
            if last_error is not None:
                raise last_error
            raise NativeLaneError("Apache readiness timed out")
        try:
            # Acceptance always remains the unchanged strict verifier.
            observed = verified_workers(process.pid, uid, gid)
            return result, observed
        except NativeLaneError as error:
            if not _startup_transition(error, process.pid, uid, gid):
                raise
            remaining = ready - time.monotonic()
            if remaining <= 0:
                raise
            last_error = error
            time.sleep(min(0.05, remaining))
