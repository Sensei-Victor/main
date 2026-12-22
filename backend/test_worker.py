import json
import os
import time
from pathlib import Path

import pytest

import db
import stego
import worker


class FakeStorage:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.jobs = self.root / "jobs"
        self.jobs.mkdir(parents=True, exist_ok=True)

    def job_dir(self, job_id):
        d = self.jobs / job_id
        d.mkdir(parents=True, exist_ok=True)
        return d

    def get_job_input_path(self, job_id, name):
        path = self.job_dir(job_id) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        return str(path)

    def get_job_output_path(self, job_id, name):
        path = self.job_dir(job_id) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        return str(path)


@pytest.fixture
def storage(tmp_path):
    return FakeStorage(tmp_path)


def _write_text(storage, job_id, name, content):
    path = Path(storage.get_job_input_path(job_id, name))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return str(path)



def _write_bytes(storage, job_id, name, content):
    path = Path(storage.get_job_input_path(job_id, name))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return str(path)


def test_process_embed_success(storage, monkeypatch):
    job_id = "embed-1"
    _write_bytes(storage, job_id, "input.wav", b"wave")
    _write_text(storage, job_id, "message.txt", "secret")

    output_path = storage.get_job_output_path(job_id, "output.wav")

    def fake_embed(input_path, message, output_path):
        Path(output_path).write_bytes(b"embedded")
        return {"bytes": 9}

    monkeypatch.setattr(worker, "embed_metadata", fake_embed)

    result = worker.process_embed(
        {
            "job_id": job_id,
            "input_path": storage.get_job_input_path(job_id, "input.wav"),
            "message_path": storage.get_job_input_path(job_id, "message.txt"),
            "output_path": output_path,
        },
        storage,
    )

    assert result["output_path"] == output_path
    assert Path(output_path).read_bytes() == b"embedded"
    assert result["message"] == "secret"


def test_process_embed_failure(storage, monkeypatch):
    job_id = "embed-2"
    _write_bytes(storage, job_id, "input.wav", b"wave")
    _write_text(storage, job_id, "message.txt", "secret")

    def fail_embed(input_path, message, output_path):
        raise RuntimeError("embed failed")

    monkeypatch.setattr(worker, "embed_metadata", fail_embed)

    with pytest.raises(RuntimeError):
        worker.process_embed(
            {
                "job_id": job_id,
                "input_path": storage.get_job_input_path(job_id, "input.wav"),
                "message_path": storage.get_job_input_path(job_id, "message.txt"),
                "output_path": storage.get_job_output_path(job_id, "output.wav"),
            },
            storage,
        )


def test_process_extract_success(storage, monkeypatch):
    job_id = "extract-1"
    _write_bytes(storage, job_id, "input.wav", b"wave")

    output_path = storage.get_job_output_path(job_id, "message.txt")

    def fake_extract(input_path, output_path):
        Path(output_path).write_text("recovered")
        return {"message": "recovered"}

    monkeypatch.setattr(worker, "extract_metadata", fake_extract)

    result = worker.process_extract(
        {
            "job_id": job_id,
            "input_path": storage.get_job_input_path(job_id, "input.wav"),
            "output_path": output_path,
        },
        storage,
    )

    assert result["output_path"] == output_path
    assert Path(output_path).read_text() == "recovered"


def test_process_extract_failure(storage, monkeypatch):
    job_id = "extract-2"
    _write_bytes(storage, job_id, "input.wav", b"wave")

    def fail_extract(input_path, output_path):
        raise RuntimeError("extract failed")

    monkeypatch.setattr(worker, "extract_metadata", fail_extract)

    with pytest.raises(RuntimeError):
        worker.process_extract(
            {
                "job_id": job_id,
                "input_path": storage.get_job_input_path(job_id, "input.wav"),
                "output_path": storage.get_job_output_path(job_id, "message.txt"),
            },
            storage,
        )


def test_process_silent_witness_success(storage, monkeypatch):
    job_id = "witness-1"
    _write_text(storage, job_id, "input.json", json.dumps({"tx": "abc"}))

    output_path = storage.get_job_output_path(job_id, "witness.json")

    def fake_witness(input_path, output_path):
        Path(output_path).write_text(json.dumps({"witness": [1, 2]}))
        return {"witness": [1, 2]}

    monkeypatch.setattr(worker, "generate_silent_witness", fake_witness)

    result = worker.process_silent_witness(
        {
            "job_id": job_id,
            "input_path": storage.get_job_input_path(job_id, "input.json"),
            "output_path": output_path,
        },
        storage,
    )

    assert result["output_path"] == output_path
    assert json.loads(Path(output_path).read_text()) == {"witness": [1, 2]}


def test_process_silent_witness_failure(storage, monkeypatch):
    job_id = "witness-2"
    _write_text(storage, job_id, "input.json", json.dumps({"tx": "abc"}))

    def fail_witness(input_path, output_path):
        raise RuntimeError("witness failed")

    monkeypatch.setattr(worker, "generate_silent_witness", fail_witness)

    with pytest.raises(RuntimeError):
        worker.process_silent_witness(
            {
                "job_id": job_id,
                "input_path": storage.get_job_input_path(job_id, "input.json"),
                "output_path": storage.get_job_output_path(job_id, "witness.json"),
            },
            storage,
        )


def test_process_verify_tx_success(storage, monkeypatch):
    job_id = "verify-1"
    _write_text(storage, job_id, "tx.json", json.dumps({"tx_id": "abc"}))

    output_path = storage.get_job_output_path(job_id, "status.json")

    def fake_verify(tx_id):
        return {"status": "confirmed", "tx_id": tx_id}

    monkeypatch.setattr(worker, "verify_transaction_status", fake_verify)

    result = worker.process_verify_tx(
        {
            "job_id": job_id,
            "input_path": storage.get_job_input_path(job_id, "tx.json"),
            "output_path": output_path,
        },
        storage,
    )

    assert result["output_path"] == output_path
    assert json.loads(Path(output_path).read_text()) == {
        "status": "confirmed",
        "tx_id": "abc",
    }


def test_process_verify_tx_failure(storage, monkeypatch):
    job_id = "verify-2"
    _write_text(storage, job_id, "tx.json", json.dumps({"tx_id": "abc"}))

    def fail_verify(tx_id):
        raise RuntimeError("verify failed")

    monkeypatch.setattr(worker, "verify_transaction_status", fail_verify)

    with pytest.raises(RuntimeError):
        worker.process_verify_tx(
            {
                "job_id": job_id,
                "input_path": storage.get_job_input_path(job_id, "tx.json"),
                "output_path": storage.get_job_output_path(job_id, "status.json"),
            },
            storage,
        )


def test_is_fatal_value_error_non_verify():
    assert worker.is_fatal("embed", ValueError("bad input")) is True
    assert worker.is_fatal("extract", ValueError("bad input")) is True
    assert worker.is_fatal("silent_witness", ValueError("bad input")) is True


def test_is_fatal_value_error_verify_tx():
    assert worker.is_fatal("verify_tx", ValueError("bad input")) is False


def test_is_fatal_dependency_error_retryable():
    class DependencyError(Exception):
        pass

    err = DependencyError("temporary failure")
    assert worker.is_fatal("embed", err) is False
    assert worker.is_fatal("extract", err) is False
    assert worker.is_fatal("silent_witness", err) is False
    assert worker.is_fatal("verify_tx", err) is False


# --- Async embed jobs in the isolated stego pool (issue #1723) ---------------

_TEST_PROCESS_PID = os.getpid()


def _fake_embed_process(source_path, output_path, metadata, progress_callback=None):
    """Stand-in for ``stego._embed_metadata_process`` that needs no ffmpeg."""
    mode = metadata.get("mode")
    if mode == "crash":
        if os.getpid() == _TEST_PROCESS_PID:
            raise RuntimeError("embed ran in the worker process, not a pool child")
        os._exit(1)  # the pool child dies, as it does when an rlimit kills it
    if mode == "memory":
        raise MemoryError("synthetic allocation failure")
    if mode == "invalid":
        raise ValueError("synthetic invalid payload")
    frames = metadata.get("frames", 3)
    total = metadata.get("total", frames)
    started = time.monotonic()
    for done in range(1, frames + 1):
        if progress_callback is not None:
            progress_callback(done, total)
    Path(output_path).write_text(
        json.dumps({"pid": os.getpid(), "child_seconds": time.monotonic() - started})
    )


@pytest.fixture
def fake_stego_pool(monkeypatch):
    """Fresh stego pool whose children run the fake embed."""
    monkeypatch.setattr(stego, "_embed_metadata_process", _fake_embed_process)
    stego._reset_stego_pool()
    yield
    stego._reset_stego_pool()


def _embed(tmp_path, metadata, callback):
    output = tmp_path / "out.mp4"
    stego.embed_metadata(tmp_path / "in.mp4", output, metadata, progress_callback=callback)
    return json.loads(output.read_text())


def test_embed_with_progress_runs_in_pool_child(tmp_path, fake_stego_pool):
    seen = []
    result = _embed(tmp_path, {"frames": 3}, lambda done, total: seen.append((done, total, os.getpid())))

    assert result["pid"] != os.getpid()
    assert seen == [(1, 3, os.getpid()), (2, 3, os.getpid()), (3, 3, os.getpid())]


def test_embed_progress_unknown_total_is_relayed(tmp_path, fake_stego_pool):
    seen = []
    _embed(tmp_path, {"frames": 2, "total": None}, lambda done, total: seen.append((done, total)))

    assert seen == [(1, None), (2, None)]


def test_embed_progress_full_channel_coalesces_without_blocking(tmp_path, fake_stego_pool, monkeypatch):
    monkeypatch.setattr(stego, "DEFAULT_STEGO_PROGRESS_QUEUE_SIZE", 1, raising=False)
    frames = 400
    seen = []

    def slow_callback(done, total):
        seen.append((done, total))
        time.sleep(0.01)

    started = time.monotonic()
    result = _embed(tmp_path, {"frames": frames}, slow_callback)
    elapsed = time.monotonic() - started

    dones = [done for done, _ in seen]
    assert dones == sorted(set(dones))  # in order, never backwards or repeated
    assert seen[-1] == (frames, frames)  # the final frame is always reported
    assert len(seen) < frames  # updates were dropped instead of queued without bound
    assert result["child_seconds"] < frames * 0.01  # the child never waited on the slow parent
    assert elapsed < frames * 0.01


def test_embed_broken_pool_maps_to_limit_exceeded(tmp_path, fake_stego_pool):
    with pytest.raises(stego.StegoLimitExceededError):
        _embed(tmp_path, {"mode": "crash"}, lambda done, total: None)
    assert stego._STEGO_POOL is None  # the broken pool is discarded

    seen = []
    _embed(tmp_path, {"frames": 1}, lambda done, total: seen.append(done))
    assert seen == [1]


def test_embed_broken_pool_does_not_hang_when_parent_handles_sigterm(tmp_path, fake_stego_pool, monkeypatch):
    # The job worker installs a SIGTERM handler before the pool forks; the
    # executor must still be able to terminate the surviving children.
    import signal
    import threading

    previous = signal.signal(signal.SIGTERM, lambda signum, frame: None)
    try:
        pool = stego._get_stego_pool()
        for warmup in [pool.submit(time.sleep, 0.3) for _ in range(stego.DEFAULT_STEGO_POOL_MAX_WORKERS)]:
            warmup.result()
        outcome = []

        def run():
            try:
                _embed(tmp_path, {"mode": "crash"}, lambda done, total: None)
            except RuntimeError as exc:
                outcome.append(exc)

        runner = threading.Thread(target=run, daemon=True)
        runner.start()
        runner.join(timeout=30)
        hung = runner.is_alive()
        if hung:
            stego._STEGO_POOL = None  # do not wait on the stuck executor in teardown
    finally:
        signal.signal(signal.SIGTERM, previous)

    assert not hung
    assert len(outcome) == 1 and isinstance(outcome[0], stego.StegoLimitExceededError)


def test_embed_memory_error_maps_to_limit_exceeded(tmp_path, fake_stego_pool):
    with pytest.raises(stego.StegoLimitExceededError):
        _embed(tmp_path, {"mode": "memory"}, lambda done, total: None)


def test_embed_processing_error_propagates_unchanged(tmp_path, fake_stego_pool):
    with pytest.raises(ValueError, match="synthetic invalid payload"):
        _embed(tmp_path, {"mode": "invalid"}, lambda done, total: None)


def test_embed_callback_error_raised_after_child_stops_writing(tmp_path, fake_stego_pool):
    def failing_callback(done, total):
        if done == 2:
            raise RuntimeError("progress sink failed")

    with pytest.raises(RuntimeError, match="progress sink failed"):
        _embed(tmp_path, {"frames": 5}, failing_callback)
    assert (tmp_path / "out.mp4").exists()


class _LostChannel:
    """A progress queue whose manager connection is gone on both ends."""

    def put_nowait(self, item):
        raise BrokenPipeError("progress manager gone")

    def get(self, timeout=None):
        raise EOFError

    def get_nowait(self):
        raise EOFError


class _LostChannelManager:
    def Queue(self, maxsize=0):
        return _LostChannel()


def test_embed_lost_progress_channel_still_completes_with_final_count(tmp_path, fake_stego_pool, monkeypatch):
    monkeypatch.setattr(stego, "_get_progress_manager", lambda: _LostChannelManager(), raising=False)
    seen = []

    result = _embed(tmp_path, {"frames": 3}, lambda done, total: seen.append((done, total)))

    assert result["pid"] != os.getpid()
    assert seen == [(3, 3)]


@pytest.fixture
def leased_embed_job(tmp_path, monkeypatch):
    saved = dict(db._JOBS)
    db._JOBS.clear()
    monkeypatch.setattr(db, "JOB_PROGRESS_MIN_INTERVAL_SECONDS", 0)
    input_path = tmp_path / "input.mp4"
    input_path.write_bytes(b"synthetic")
    monkeypatch.setattr(worker, "get_job_input_path", lambda job_id: input_path)
    monkeypatch.setattr(worker, "get_job_output_path", lambda job_id: tmp_path / "output.mp4")
    monkeypatch.setattr(worker, "insert_proof_event", lambda **kwargs: {"id": 1})
    calls = []
    real_report = worker.report_job_progress

    def recording_report(job_id, phase, percent=None, **kwargs):
        stored = real_report(job_id, phase, percent, **kwargs)
        calls.append({"phase": phase, "percent": percent, "generation": kwargs.get("generation"),
                      "stored": stored, "pid": os.getpid()})
        return stored

    monkeypatch.setattr(worker, "report_job_progress", recording_report)
    db.enqueue_job("embed", {"filename": "clip.mp4", "metadata": {"frames": 4, "proofId": "p-1"}})
    job = db.lease_job("worker-test", ["embed"])
    yield job, calls
    db._JOBS.clear()
    db._JOBS.update(saved)


def test_process_embed_relays_fenced_progress_from_pool(fake_stego_pool, leased_embed_job, tmp_path):
    job, calls = leased_embed_job

    worker.process_embed(job)

    embedding = [c for c in calls if c["phase"] == "embedding"]
    assert [c["percent"] for c in embedding] == [25.0, 50.0, 75.0, 100.0]
    assert all(c["generation"] == job["_claim_generation"] and c["stored"] for c in embedding)
    assert all(c["pid"] == os.getpid() for c in embedding)
    assert json.loads((tmp_path / "output.mp4").read_text())["pid"] != os.getpid()


def test_process_embed_progress_from_stale_claim_is_ignored(fake_stego_pool, leased_embed_job):
    job, calls = leased_embed_job
    db._JOBS[job["id"]]["_claim_generation"] = job["_claim_generation"] + 1  # re-leased elsewhere

    worker.process_embed(job)

    embedding = [c for c in calls if c["phase"] == "embedding"]
    assert embedding and not any(c["stored"] for c in embedding)
    assert db.get_job(job["id"])["progress"] is None
