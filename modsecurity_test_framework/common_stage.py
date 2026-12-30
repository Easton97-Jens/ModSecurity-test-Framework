"""Linux supervision for a single-purpose Common Rust CLI, not a host sandbox."""

from __future__ import annotations

import ctypes
import os
from pathlib import Path
import resource
import select
import signal
import stat
import subprocess
import time

MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_CHILDREN = 128
CLEANUP_SECONDS = 5


class StageSupervisionError(ValueError):
    """The owned Common stage cannot be supervised or cleaned safely."""


def require(value, message):
    if not value:
        raise StageSupervisionError(message)


def children():
    value = Path(f"/proc/self/task/{os.getpid()}/children").read_text()
    result = tuple(int(item) for item in value.split())
    require(
        len(result) <= MAX_CHILDREN, "Common stage child inventory exceeds its bound"
    )
    return result


def _prctl(option, value):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(option, value, 0, 0, 0) != 0:
        raise StageSupervisionError("Common child subreaper operation failed")


def subreaper():
    previous = ctypes.c_int()
    _prctl(37, ctypes.byref(previous))
    return previous.value


def _check_scope():
    root = Path("/").stat()
    require(
        stat.S_ISDIR(root.st_mode) and root.st_uid == 0 and not root.st_mode & 0o022,
        "Common stage requires a protected physical neutral CWD",
    )
    require(
        len(tuple(Path("/proc/self/task").iterdir())) == 1,
        "Common stage requires its single OS thread",
    )
    require(
        signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
        "Common stage requires default waitable SIGCHLD handling",
    )
    require(not children(), "Common stage refuses pre-existing foreign children")


def _child_limits(inherited_mask):
    signal.pthread_sigmask(signal.SIG_SETMASK, inherited_mask)
    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    limit = (
        MAX_FILE_BYTES if soft == resource.RLIM_INFINITY else min(soft, MAX_FILE_BYTES)
    )
    resource.setrlimit(resource.RLIMIT_FSIZE, (limit, hard))


def _termination(selected_signal, _frame):
    raise SystemExit(128 + selected_signal)


def _cleanup(process):
    # WNOWAIT keeps the leader reserved until this first group signal. Refuse
    # a lost/externally reaped leader instead of signalling a recycled number.
    os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    os.killpg(process.pid, signal.SIGTERM)
    deadline = time.monotonic() + CLEANUP_SECONDS
    hard_at = time.monotonic() + 0.2
    reaped = []
    while time.monotonic() < deadline:
        current = children()
        for pid in current:
            descriptor = os.pidfd_open(pid)
            try:
                selected = (
                    signal.SIGKILL if time.monotonic() >= hard_at else signal.SIGTERM
                )
                try:
                    signal.pidfd_send_signal(descriptor, selected)
                except ProcessLookupError:
                    pass
                if pid != process.pid:
                    waited, _status = os.waitpid(pid, os.WNOHANG)
                    if waited:
                        reaped.append(waited)
            finally:
                os.close(descriptor)
        process.poll()
        if not children():
            process.wait(timeout=1)
            try:
                os.killpg(process.pid, 0)
            except ProcessLookupError:
                return reaped
            raise StageSupervisionError(
                "Common stage group identifier remains occupied"
            )
        time.sleep(0.01)
    raise StageSupervisionError(
        "Common stage left owned descendants after bounded cleanup"
    )


def _restore(descriptor, previous_reaper, previous_term, previous_mask, failure):
    actions = [
        ("pidfd", lambda: os.close(descriptor) if descriptor is not None else None),
        ("subreaper", lambda: _prctl(36, previous_reaper)),
        ("SIGTERM", lambda: signal.signal(signal.SIGTERM, previous_term)),
        (
            "signal mask",
            lambda: signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask),
        ),
    ]
    for name, restore in actions:
        try:
            restore()
        except BaseException as error:
            if failure is None:
                failure = error
            else:
                failure.add_note(
                    "Common " + name + " restoration failed: " + type(error).__name__
                )
    return failure


def run_stage(command, environment, stdout, stderr, *, timeout, observation):
    """Keep the leader unreaped, adopt descendants, and reject exit-zero leaks."""
    _check_scope()
    require(timeout > 0, "Common stage timeout budget is exhausted")
    require(
        command
        and all(type(item) is str and "\x00" not in item for item in command)
        and Path(command[0]).is_absolute(),
        "Common stage requires explicit argv",
    )
    previous_reaper = subreaper()
    previous_term = signal.signal(signal.SIGTERM, _termination)
    process, descriptor, failure, leftovers = None, None, None, ()
    observation.update(cwd="/", process_group_gone=False, exit_code=None)
    try:
        _prctl(36, 1)
        # Do not let an asynchronous caller interruption lose a just-spawned
        # child before its ownership handle is assigned. The child restores the
        # inherited mask before exec; the parent unmasks only after pidfd_open.
        spawn_mask = signal.pthread_sigmask(
            signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT, signal.SIGALRM}
        )
        try:
            process = subprocess.Popen(
                command,
                cwd="/",
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
                start_new_session=True,
                close_fds=True,
                preexec_fn=lambda: _child_limits(spawn_mask),
            )
            observation.update(pid=process.pid, process_group_id=process.pid)
            descriptor = os.pidfd_open(process.pid)
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, spawn_mask)
        readable, _write, _error = select.select([descriptor], [], [], timeout)
        if not readable:
            raise subprocess.TimeoutExpired(command, timeout)
        terminal = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)
        observation["exit_code"] = (
            terminal.si_status
            if terminal.si_code == os.CLD_EXITED
            else -terminal.si_status
        )
        leftovers = tuple(pid for pid in children() if pid != process.pid)
    except BaseException as error:
        failure = error
    finally:
        previous_mask = signal.pthread_sigmask(
            signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT, signal.SIGALRM}
        )
        try:
            if process is not None:
                try:
                    observation["reaped_descendants"] = _cleanup(process)
                    observation["process_group_gone"] = True
                except BaseException as error:
                    observation["cleanup_error"] = type(error).__name__
                    if failure is None:
                        failure = error
                    else:
                        failure.add_note(
                            "Common owned process cleanup failed: "
                            + type(error).__name__
                        )
        finally:
            failure = _restore(
                descriptor, previous_reaper, previous_term, previous_mask, failure
            )
    observation["unexpected_descendants"] = list(leftovers)
    if failure is not None:
        raise failure
    require(not leftovers, "exit-zero Common stage left owned descendants")
    return observation["exit_code"]
