"""Cooperating token managers: Windows adapter failures and native concurrency."""

from __future__ import annotations

import contextlib
import errno
import json
import multiprocessing
import os
import queue
import sys
import threading
import time
import types
from pathlib import Path

import pytest

from vmware_policy import tokens


class FakeCRT:
    LK_LOCK = 1
    LK_NBLCK = 3
    LK_UNLCK = 2

    def __init__(self):
        self.calls = []
        self.fds = set()
        self.mutex = threading.Lock()
        self.fail = None

    def locking(self, fd, mode, count):
        self.fds.add(fd)
        self.calls.append((os.lseek(fd, 0, os.SEEK_CUR), mode, count, os.get_inheritable(fd)))
        if mode in (self.LK_LOCK, self.LK_NBLCK):
            if self.fail == "acquire":
                raise OSError("synthetic acquisition failure")
            if not self.mutex.acquire(blocking=False):
                raise PermissionError(errno.EACCES, "synthetic locked region")
        else:
            self.mutex.release()
            if self.fail == "release":
                raise OSError("synthetic release failure")


@pytest.fixture
def windows_adapter(monkeypatch):
    crt = FakeCRT()
    monkeypatch.setitem(sys.modules, "fcntl", None)
    monkeypatch.setitem(sys.modules, "msvcrt", crt)
    return crt


def _seed(path, role_mode):
    tokens._write(path, {})
    if role_mode:
        tokens.enable_roles(path)


def _slow_reads():
    for name in ("_read", "_read_v2"):
        original = getattr(tokens, name)

        def slow(path, original=original):
            result = original(path)
            time.sleep(0.03)
            return result

        setattr(tokens, name, slow)


def _error_codes(exc):
    chain = []
    while exc is not None and len(chain) < 4:
        chain.append({"type": type(exc).__name__, "errno": getattr(exc, "errno", None),
                      "winerror": getattr(exc, "winerror", None)})
        exc = exc.__cause__
    return chain


@contextlib.contextmanager
def _lock_observations(events, *, api=None):
    # Observe each native lock attempt without changing its result or timing.
    if api is None:
        if os.name != "nt":
            yield
            return
        import msvcrt
        api = msvcrt
    msvcrt = api
    original = msvcrt.locking
    acquired_at = None

    def observed(fd, mode, count):
        nonlocal acquired_at
        started = time.monotonic()
        event = {"phase": "acquire" if mode in (msvcrt.LK_LOCK, msvcrt.LK_NBLCK) else "release",
                 "started_monotonic": started, "pid": os.getpid()}
        try:
            value = original(fd, mode, count)
            event["ok"] = True
            if mode in (msvcrt.LK_LOCK, msvcrt.LK_NBLCK):
                acquired_at = time.monotonic()
            elif acquired_at is not None:
                event["held_seconds"] = started - acquired_at
            return value
        except OSError as exc:
            event.update(ok=False, errors=_error_codes(exc))
            raise
        finally:
            event["elapsed_seconds"] = time.monotonic() - started
            events.append(event)

    msvcrt.locking = observed
    try:
        yield
    finally:
        msvcrt.locking = original


def _create_worker(path, role_mode, name, start, results, delay=False, windows_shim=False):
    if windows_shim:
        import fcntl as kernel

        def locking(fd, mode, count):
            assert os.lseek(fd, 0, os.SEEK_CUR) == 0 and count == 1
            try:
                operation = kernel.LOCK_UN if mode == 2 else kernel.LOCK_EX
                if mode == 3:
                    operation |= kernel.LOCK_NB
                kernel.flock(fd, operation)
            except BlockingIOError as exc:
                raise PermissionError(errno.EACCES, "simulated Windows region contention") from exc

        sys.modules["msvcrt"] = types.SimpleNamespace(
            LK_LOCK=1, LK_NBLCK=3, LK_UNLCK=2, locking=locking
        )
        sys.modules["fcntl"] = None
    if delay:
        _slow_reads()
    events = []
    diagnostic = {"manager": name, "pid": os.getpid(), "lock_calls": events}
    start.wait(timeout=30)
    started = time.monotonic()
    try:
        # Only process workers wrap msvcrt; thread tests share the module.
        with _lock_observations(events) if delay else contextlib.nullcontext():
            secret = tokens.create_token(name, Path(path), role="reader" if role_mode else None)
        error = None
    except Exception as exc:
        secret, error = None, type(exc).__name__
        diagnostic["errors"] = _error_codes(exc)
    diagnostic["elapsed_seconds"] = time.monotonic() - started
    results.put((name, secret, error, diagnostic))


class TokenUpdateLossError(AssertionError):
    """Only a completed, error-free manager group can report a lost update."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(f"token-race-result={reason}")



def _collect_manager_results(workers, results, *, processes, record_property=None):
    deadline = time.monotonic() + 60
    rows = []
    try:
        # Drain while children are alive: Queue feeder threads must flush before exit.
        while len(rows) < len(workers):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                rows.append(results.get(timeout=min(0.1, remaining)))
            except queue.Empty:
                if not any(worker.is_alive() for worker in workers):
                    break
        for worker in workers:
            worker.join(max(0, deadline - time.monotonic()))
        alive = [worker for worker in workers if worker.is_alive()]
        if record_property is not None:
            record_property("manager_diagnostics", json.dumps([row[3] for row in rows]))
            record_property("manager_exit_state", json.dumps([
                {"name": worker.name, "pid": worker.pid if processes else None,
                 "alive": worker.is_alive(),
                 "exitcode": worker.exitcode if processes else None}
                for worker in workers
            ]))
        assert not alive, "token managers did not exit within the test window"
        if processes:
            assert all(worker.exitcode == 0 for worker in workers), "token manager process failed"
        assert len(rows) == len(workers), "token manager results missing"
        return rows
    finally:
        if processes:
            for worker in workers:
                if worker.is_alive():
                    worker.terminate()
                    worker.join(5)
            results.close()
            results.join_thread()


def _create_group(path, role_mode, *, processes, windows_shim=False, record_property=None):
    ctx = multiprocessing.get_context("spawn") if processes else None
    start = ctx.Barrier(12) if ctx else threading.Barrier(12)
    results = ctx.Queue() if ctx else queue.Queue()
    factory = ctx.Process if ctx else threading.Thread
    workers = [
        factory(
            target=_create_worker,
            args=(str(path), role_mode, f"user{i}", start, results, processes, windows_shim),
            daemon=True,
        )
        for i in range(12)
    ]
    for worker in workers:
        worker.start()
    rows = _collect_manager_results(
        workers, results, processes=processes, record_property=record_property
    )
    errors = [error for _, _, error, _ in rows if error]
    assert not errors, f"token manager errors: {errors}"
    if tokens.list_tokens(path) != sorted(f"user{i}" for i in range(12)):
        raise TokenUpdateLossError("lost_updates")
    store = tokens.TokenStore(path)
    valid = all(store.identify(secret) == name for name, secret, _, _ in rows)
    if not valid:
        raise TokenUpdateLossError("invalid_returned_secret")
    assert all(store.role_of(f"user{i}") == ("reader" if role_mode else "admin") for i in range(12))


@pytest.mark.parametrize("role_mode", [False, True], ids=["legacy", "v2"])
def test_windows_adapter_keeps_all_thread_updates(
    tmp_path, monkeypatch, windows_adapter, role_mode
):
    path = tmp_path / "mcp-tokens"
    _seed(path, role_mode)
    for name in ("_read", "_read_v2"):
        original = getattr(tokens, name)

        def slow(path, original=original):
            result = original(path)
            time.sleep(0.03)
            return result

        monkeypatch.setattr(tokens, name, slow)
    _create_group(path, role_mode, processes=False)
    assert windows_adapter.calls
    assert all(
        offset == 0 and count == 1 and not inherited
        for offset, _, count, inherited in windows_adapter.calls
    )


@pytest.mark.parametrize("failure", ["open", "acquire"])
def test_windows_acquisition_failure_leaves_token_data_unchanged(
    tmp_path, monkeypatch, windows_adapter, failure
):
    path = tmp_path / "mcp-tokens"
    _seed(path, True)
    before = (path.read_bytes(), tokens.v2_file(path).read_bytes())
    windows_adapter.calls.clear()
    if failure == "open":

        def blocked(*args, **kwargs):
            raise PermissionError("synthetic open failure")

        monkeypatch.setattr(tokens.os, "open", blocked)
    else:
        windows_adapter.fail = "acquire"
    with pytest.raises(tokens.TokenError, match="not changed"):
        tokens.create_token("new", path, role="reader")
    assert (path.read_bytes(), tokens.v2_file(path).read_bytes()) == before
    assert not any(mode == windows_adapter.LK_UNLCK for _, mode, _, _ in windows_adapter.calls[-1:])


def test_windows_unlock_error_reports_possible_commit(tmp_path, windows_adapter):
    path = tmp_path / "mcp-tokens"
    _seed(path, False)
    windows_adapter.fail = "release"
    with pytest.raises(tokens.TokenError, match="may already be committed"):
        tokens.create_token("saved", path)
    assert tokens.list_tokens(path) == ["saved"]
    windows_adapter.fail = None
    tokens.create_token("next", path)
    assert tokens.list_tokens(path) == ["next", "saved"]


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows region locks")
@pytest.mark.parametrize("role_mode", [False, True], ids=["legacy", "v2"])
@pytest.mark.parametrize("processes", [False, True], ids=["threads", "processes"])
def test_native_create_keeps_all_updates(
    tmp_path, monkeypatch, record_property, role_mode, processes
):
    path = tmp_path / "mcp-tokens"
    _seed(path, role_mode)
    if not processes:
        for name in ("_read", "_read_v2"):
            original = getattr(tokens, name)

            def slow(path, original=original):
                result = original(path)
                time.sleep(0.03)
                return result

            monkeypatch.setattr(tokens, name, slow)
    try:
        _create_group(path, role_mode, processes=processes, record_property=record_property)
    except TokenUpdateLossError as exc:
        record_property("completed_error_free_managers", "12")
        record_property("token_race_result", exc.reason)
        raise
    record_property("completed_error_free_managers", "12")
    record_property("token_race_result", "all_updates_retained")


def _manage(path, operation):
    try:
        if operation == "enable":
            return {"ok": tokens.enable_roles(path)}
        if operation == "revoke":
            tokens.revoke_token("remove", path)
            return {"ok": None}
        if operation == "role":
            return {"ok": tokens.set_role("promote", "reader", path)}
        secret = tokens.create_token("new", path, role="reader")
        return {"ok": "created", "secret": secret}
    except tokens.TokenError:
        return {"error": "TokenError"}


def _mixed_seed(path):
    return {name: tokens.create_token(name, path) for name in ("keep", "remove", "promote")}


def _projection(path, outcomes):
    store = tokens.TokenStore(path)
    clean = {
        name: {k: v for k, v in result.items() if k != "secret"}
        for name, result in outcomes.items()
    }
    return clean, {name: store.role_of(name) for name in tokens.list_tokens(path)}


def _mixed_worker(path, operation, start, results):
    _slow_reads()
    start.wait(timeout=30)
    try:
        results.put((operation, _manage(Path(path), operation)))
    except Exception as exc:
        results.put((operation, {"unexpected": type(exc).__name__}))


def _mixed_group(tmp_path, *, processes):
    import itertools

    path = tmp_path / "concurrent" / "mcp-tokens"
    initial = _mixed_seed(path)
    operations = ("create", "revoke", "role", "enable")
    ctx = multiprocessing.get_context("spawn") if processes else None
    start = ctx.Barrier(4) if ctx else threading.Barrier(4)
    results = ctx.Queue() if ctx else queue.Queue()
    factory = ctx.Process if ctx else threading.Thread
    workers = [
        factory(target=_mixed_worker, args=(str(path), operation, start, results), daemon=True)
        for operation in operations
    ]
    # Thread workers share the module: widening reads is unnecessary there.
    if not processes:

        def thread_worker(operation):
            start.wait(timeout=30)
            results.put((operation, _manage(path, operation)))

        workers = [
            threading.Thread(target=thread_worker, args=(operation,), daemon=True)
            for operation in operations
        ]
    for worker in workers:
        worker.start()
    outcomes = dict(_collect_manager_results(workers, results, processes=processes))
    assert not any("unexpected" in result for result in outcomes.values())
    actual = _projection(path, outcomes)
    store = tokens.TokenStore(path)
    valid_initial = all(store.identify(initial[name]) == name for name in ("keep", "promote"))
    assert valid_initial, "migration and role changes must preserve existing token hashes"
    assert store.identify(initial["remove"]) is None
    if "secret" in outcomes["create"]:
        valid = tokens.TokenStore(path).identify(outcomes["create"]["secret"]) == "new"
        assert valid, "created token must remain usable"
    serial_results = []
    for index, ordering in enumerate(itertools.permutations(operations)):
        serial = tmp_path / f"serial-{index}" / "mcp-tokens"
        _mixed_seed(serial)
        serial_outcomes = {operation: _manage(serial, operation) for operation in ordering}
        serial_results.append(_projection(serial, serial_outcomes))
    assert actual in serial_results, "mixed operations must match a complete serial ordering"


def test_windows_adapter_mixed_operations_are_serializable(tmp_path, windows_adapter):
    _mixed_group(tmp_path, processes=False)


def test_windows_descriptor_is_closed_after_body_error(tmp_path, windows_adapter):
    path = tmp_path / "mcp-tokens"
    with pytest.raises(ValueError, match="body failed"):
        with tokens._exclusive(path):
            raise ValueError("body failed")
    with tokens._exclusive(path):
        pass
    assert [mode for _, mode, _, _ in windows_adapter.calls] == [3, 2, 3, 2]
    assert (tmp_path / "mcp-tokens.lock").exists()


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows region locks")
@pytest.mark.parametrize("processes", [False, True], ids=["threads", "processes"])
def test_native_mixed_operations_are_serializable(tmp_path, processes):
    _mixed_group(tmp_path, processes=processes)


def _hold_lock(path, channel):
    try:
        with tokens._exclusive(Path(path)):
            channel.send_bytes(b"ready")
            if channel.poll(40):
                channel.recv_bytes()
    finally:
        channel.close()


def _holder(path):
    ctx = multiprocessing.get_context("spawn")
    parent, child = ctx.Pipe()
    process = ctx.Process(target=_hold_lock, args=(str(path), child))
    process.start()
    child.close()
    if not parent.poll(30) or parent.recv_bytes() != b"ready":
        process.terminate()
        process.join(5)
        parent.close()
        raise AssertionError("native lock holder did not start")
    return process, parent


def _release_holder(process, release):
    # Pipe send has no cross-process Condition state left behind by terminate().
    if process.is_alive():
        try:
            release.send_bytes(b"release")
        except (BrokenPipeError, EOFError, OSError):
            pass


def _stop_holder(process, release):
    try:
        _release_holder(process, release)
        process.join(5)
        if process.is_alive():
            process.terminate()
            process.join(5)
    finally:
        release.close()


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows region locks")
def test_native_competitor_waits_then_succeeds(tmp_path):
    path = tmp_path / "mcp-tokens"
    _seed(path, False)
    process, release = _holder(path)
    timer = threading.Timer(0.25, _release_holder, args=(process, release))
    timer.start()
    started = time.monotonic()
    try:
        secret = tokens.create_token("waited", path)
        assert time.monotonic() - started >= 0.1
        valid = tokens.TokenStore(path).identify(secret) == "waited"
        assert valid
    finally:
        timer.cancel()
        _stop_holder(process, release)
    assert process.exitcode == 0


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows region locks")
def test_native_competitor_times_out_without_writing(tmp_path):
    path = tmp_path / "mcp-tokens"
    _seed(path, True)
    before = (path.read_bytes(), tokens.v2_file(path).read_bytes())
    process, release = _holder(path)
    started = time.monotonic()
    try:
        with pytest.raises(tokens.TokenError, match="not changed"):
            tokens.create_token("blocked", path, role="reader")
        assert time.monotonic() - started >= 10, (
            "The region budget must expire rather than bypass contention"
        )
        assert (path.read_bytes(), tokens.v2_file(path).read_bytes()) == before
    finally:
        _stop_holder(process, release)
    assert process.exitcode == 0


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows region locks")
def test_native_process_termination_releases_region(tmp_path):
    path = tmp_path / "mcp-tokens"
    _seed(path, False)
    process, release = _holder(path)
    try:
        process.terminate()
        process.join(10)
        assert not process.is_alive()
        secret = tokens.create_token("after", path)
        valid = tokens.TokenStore(path).identify(secret) == "after"
        assert valid
    finally:
        _stop_holder(process, release)


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows path aliases")
def test_native_case_variants_use_the_same_lock(tmp_path):
    path = tmp_path / "mcp-tokens"
    _seed(path, True)
    alias = Path(str(path).swapcase())
    if not alias.exists() or not alias.samefile(path):
        pytest.skip("fixture filesystem does not provide case-insensitive aliases")
    process, release = _holder(path)
    timer = threading.Timer(0.25, _release_holder, args=(process, release))
    timer.start()
    started = time.monotonic()
    try:
        secret = tokens.create_token("alias", alias, role="reader")
        assert time.monotonic() - started >= 0.1
        valid = tokens.TokenStore(path).identify(secret) == "alias"
        assert valid
    finally:
        timer.cancel()
        _stop_holder(process, release)


def test_unavailable_backend_refuses_before_data_changes(tmp_path, monkeypatch, windows_adapter):
    path = tmp_path / "mcp-tokens"
    _seed(path, True)
    before = (path.read_bytes(), tokens.v2_file(path).read_bytes())
    with monkeypatch.context() as patch:
        patch.setitem(sys.modules, "msvcrt", None)
        with pytest.raises(tokens.TokenError, match="not changed"):
            tokens.create_token("new", path, role="reader")
    assert (path.read_bytes(), tokens.v2_file(path).read_bytes()) == before
    tokens.create_token("next", path, role="reader")


@pytest.mark.parametrize("failure", ["acquire", "release", "body", None])
def test_windows_descriptor_close_and_thread_release(
    tmp_path, monkeypatch, windows_adapter, failure
):
    path = tmp_path / "mcp-tokens"
    closed = []
    real_close = os.close

    def close(fd):
        real_close(fd)
        closed.append(fd)

    windows_adapter.fail = failure
    with monkeypatch.context() as patch:
        patch.setattr(tokens.os, "close", close)
        if failure in ("acquire", "release"):
            with pytest.raises(tokens.TokenError):
                with tokens._exclusive(path):
                    pass
        elif failure == "body":
            with pytest.raises(ValueError, match="body"):
                with tokens._exclusive(path):
                    raise ValueError("body")
        else:
            with tokens._exclusive(path):
                pass
    assert windows_adapter.fds and windows_adapter.fds.issubset(closed)
    windows_adapter.fail = None
    with tokens._exclusive(path):
        pass


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows region locks")
def test_native_open_failure_keeps_token_data_unchanged(tmp_path):
    path = tmp_path / "mcp-tokens"
    tokens._write(path, {})
    tokens._write_v2(tokens.v2_file(path), {})
    path.with_name(path.name + ".lock").mkdir()
    before = (path.read_bytes(), tokens.v2_file(path).read_bytes())
    with pytest.raises(tokens.TokenError, match="not changed"):
        tokens.create_token("blocked", path, role="reader")
    assert (path.read_bytes(), tokens.v2_file(path).read_bytes()) == before


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows region locks")
def test_native_injected_unlock_failure_preserves_committed_state(tmp_path, monkeypatch):
    import msvcrt

    path = tmp_path / "mcp-tokens"
    _seed(path, True)
    native_locking = msvcrt.locking
    calls = []

    def failed_unlock(fd, mode, count):
        calls.append((os.lseek(fd, 0, os.SEEK_CUR), mode, count, os.get_inheritable(fd)))
        native_locking(fd, mode, count)
        if mode == msvcrt.LK_UNLCK:
            raise OSError("synthetic post-unlock report failure")

    with monkeypatch.context() as patch:
        patch.setattr(msvcrt, "locking", failed_unlock)
        with pytest.raises(tokens.TokenError, match="may already be committed"):
            tokens.create_token("saved", path, role="reader")
    assert tokens.list_tokens(path) == ["saved"]
    assert all(
        offset == 0 and count == 1 and not inheritable for offset, _, count, inheritable in calls
    )
    tokens.create_token("next", path, role="reader")


@pytest.mark.skipif(os.name == "nt", reason="POSIX-kernel shim; native Windows is separate")
@pytest.mark.parametrize("role_mode", [False, True], ids=["legacy", "v2"])
def test_windows_adapter_processes_keep_all_updates(tmp_path, role_mode):
    path = tmp_path / "mcp-tokens"
    _seed(path, role_mode)
    _create_group(path, role_mode, processes=True, windows_shim=True)


def test_windows_lock_directory_failure_refuses_before_update(tmp_path, windows_adapter):
    parent = tmp_path / "ordinary-file"
    parent.write_bytes(b"unchanged")
    with pytest.raises(tokens.TokenError, match="not changed"):
        tokens.create_token("new", parent / "mcp-tokens")
    assert parent.read_bytes() == b"unchanged"
    assert not windows_adapter.calls


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows region locks")
def test_native_interrupted_migration_recovers_under_same_lock(tmp_path):
    path = tmp_path / "mcp-tokens"
    secret = tokens.create_token("recover", path)
    # The persisted state after v2 was written but before legacy was emptied.
    tokens._write_v2(tokens.v2_file(path), {"recover": (tokens._hash(secret), "admin")})
    tokens.enable_roles(path, {"recover": "reader"})
    assert tokens._read(path) == {}
    store = tokens.TokenStore(path)
    valid = store.identify(secret) == "recover"
    assert valid
    assert store.role_of("recover") == "reader"


def test_stopping_an_exited_holder_does_not_touch_release():
    class Exited:
        def is_alive(self):
            return False

        def join(self, timeout):
            pass

    class Release:
        closed = False

        def set(self):
            raise AssertionError("dead holder Event must not be touched")

        def send_bytes(self, data):
            raise AssertionError("dead holder channel must not be touched")

        def close(self):
            self.closed = True

    release = Release()
    _stop_holder(Exited(), release)
    assert release.closed



def test_holder_termination_cleanup_releases_kernel_lock(tmp_path):
    test_native_process_termination_releases_region(tmp_path)


def test_holder_normal_cleanup_closes_channel(tmp_path):
    process, channel = _holder(tmp_path / "mcp-tokens")
    _stop_holder(process, channel)
    assert process.exitcode == 0
    assert channel.closed


def test_lock_observations_keep_underlying_error_and_timing():
    error = PermissionError(13, "synthetic contention")
    error.winerror = 33

    def failing(fd, mode, count):
        raise error

    api = types.SimpleNamespace(LK_LOCK=1, LK_NBLCK=3, LK_UNLCK=2, locking=failing)
    events = []
    with _lock_observations(events, api=api):
        with pytest.raises(PermissionError) as raised:
            api.locking(5, api.LK_NBLCK, 1)
    assert raised.value is error
    assert api.locking is failing
    assert events[0]["phase"] == "acquire" and not events[0]["ok"]
    assert events[0]["elapsed_seconds"] >= 0
    assert events[0]["errors"] == [{"type": "PermissionError", "errno": 13, "winerror": 33}]


class _LargeDiagnosticQueue:
    def __init__(self, queue):
        self.queue = queue

    def put(self, row):
        row[3]['transport_padding'] = 'x' * 131072
        self.queue.put(row)


def _large_diagnostic_worker(path, role_mode, name, start, results, delay, windows_shim):
    _create_worker(
        path, role_mode, name, start, _LargeDiagnosticQueue(results), delay, windows_shim
    )


def test_process_results_are_drained_before_join(tmp_path, monkeypatch):
    path = tmp_path / 'mcp-tokens'
    _seed(path, False)
    monkeypatch.setattr(__import__(__name__, fromlist=['_create_worker']),
                        '_create_worker', _large_diagnostic_worker)
    properties = {}
    _create_group(path, False, processes=True, windows_shim=os.name != 'nt',
                  record_property=properties.__setitem__)
    diagnostics = json.loads(properties['manager_diagnostics'])
    assert len(diagnostics) == 12
    assert all(len(row['transport_padding']) == 131072 for row in diagnostics)
