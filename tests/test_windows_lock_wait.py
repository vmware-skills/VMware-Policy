"""A region wait uses a deadline, not the CRT's fixed retry opportunities."""
from __future__ import annotations

import errno
import os
import sys
from types import SimpleNamespace

import pytest

from vmware_policy import tokens


class Clock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


@pytest.fixture
def state(tmp_path, monkeypatch):
    path = tmp_path / 'mcp-tokens'
    tokens._write(path, {})
    clock = Clock()
    calls = []
    action = SimpleNamespace(run=lambda: None)

    def locking(fd, mode, count):
        calls.append((fd, mode, count, clock.now, os.lseek(fd, 0, os.SEEK_CUR)))
        if mode == 1:
            clock.now += 9
            raise OSError(errno.EDEADLK, 'old CRT retry opportunities exhausted')
        if mode == 3:
            action.run()

    backend = SimpleNamespace(LK_LOCK=1, LK_NBLCK=3, LK_UNLCK=2, locking=locking)
    monkeypatch.setitem(sys.modules, 'fcntl', None)
    monkeypatch.setitem(sys.modules, 'msvcrt', backend)
    monkeypatch.setattr(tokens, 'time', clock, raising=False)
    return path, clock, calls, action, backend


def busy(winerror=None):
    error = PermissionError(errno.EACCES, 'synthetic locked region')
    if winerror is not None:
        error.winerror = winerror
    return error


def assert_closed(calls):
    for fd in {row[0] for row in calls}:
        with pytest.raises(OSError):
            os.fstat(fd)
    assert tokens._WINDOWS_MANAGEMENT_LOCK.acquire(blocking=False)
    tokens._WINDOWS_MANAGEMENT_LOCK.release()


@pytest.mark.parametrize('winerror', [None, 33])
def test_more_than_ten_busy_attempts_can_succeed(state, winerror):
    path, clock, calls, action, backend = state
    attempts = 0

    def acquire():
        nonlocal attempts
        attempts += 1
        if attempts <= 12:
            raise busy(winerror)

    action.run = acquire
    secret = tokens.create_token('kept', path)
    valid = tokens.TokenStore(path).identify(secret) == 'kept'
    assert valid
    assert attempts == 13 and clock.now == pytest.approx(0.6)
    assert all(count == 1 and offset == 0 for _, _, count, _, offset in calls)
    assert calls[-1][1] == backend.LK_UNLCK
    assert_closed(calls)


def test_contention_expires_at_deadline_without_unlock_or_write(state):
    path, clock, calls, action, backend = state
    before = path.read_bytes()
    error = busy()
    action.run = lambda: (_ for _ in ()).throw(error)
    with pytest.raises(tokens.TokenError, match='Timed out') as raised:
        tokens.create_token('not-written', path)
    assert raised.value.__cause__ is error
    assert path.read_bytes() == before
    assert clock.now == pytest.approx(10)
    assert all(0 < seconds <= 0.05 for seconds in clock.sleeps)
    assert all(mode == backend.LK_NBLCK and started < 10 for _, mode, _, started, _ in calls)
    assert_closed(calls)


@pytest.mark.parametrize('code,winerror', [
    (errno.EBADF, None), (errno.EINVAL, None), (errno.EIO, None),
    (errno.EDEADLK, None), (errno.EACCES, 5), (errno.EACCES, 32),
])
def test_non_contention_failure_is_not_retried(state, code, winerror):
    path, clock, calls, action, backend = state
    before = path.read_bytes()
    error = OSError(code, 'synthetic non-contention failure')
    if winerror is not None:
        error.winerror = winerror
    action.run = lambda: (_ for _ in ()).throw(error)
    with pytest.raises(tokens.TokenError) as raised:
        tokens.create_token('not-written', path)
    assert raised.value.__cause__ is error
    assert path.read_bytes() == before
    assert len(calls) == 1 and calls[0][1] == backend.LK_NBLCK
    assert clock.sleeps == []
    assert_closed(calls)


def test_time_spent_in_attempt_is_part_of_budget(state):
    path, clock, calls, action, _ = state
    before = path.read_bytes()

    def almost_deadline():
        clock.now = 9.98
        raise busy()

    action.run = almost_deadline
    with pytest.raises(tokens.TokenError, match='Timed out'):
        tokens.create_token('not-written', path)
    assert clock.sleeps == pytest.approx([0.02])
    assert len(calls) == 1 and clock.now == 10
    assert path.read_bytes() == before
    assert_closed(calls)


def test_success_just_before_deadline_enters_transaction(state):
    path, clock, calls, action, _ = state
    attempts = 0

    def acquire():
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            clock.now = 9.9
            raise busy()

    action.run = acquire
    secret = tokens.create_token('kept', path)
    valid = tokens.TokenStore(path).identify(secret) == 'kept'
    assert valid and attempts == 2
    assert clock.now == pytest.approx(9.95)
    assert_closed(calls)


def test_seek_failure_does_not_enter_contention_loop(state, monkeypatch):
    path, clock, calls, _, _ = state
    before = path.read_bytes()

    def blocked(*args):
        raise PermissionError(errno.EACCES, 'synthetic seek failure')

    with monkeypatch.context() as patch:
        patch.setattr(tokens.os, 'lseek', blocked)
        with pytest.raises(tokens.TokenError):
            tokens.create_token('not-written', path)
    assert path.read_bytes() == before and calls == [] and clock.sleeps == []
    assert_closed(calls)
