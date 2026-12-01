"""WT-72 scheduler and request lifecycle tests."""

from pathlib import Path
from threading import Event, Thread

import pytest
from sqlalchemy import select

from watchtower.pipeline import ScanError, run_scan
from watchtower.scanner.scan_engine import ScanFailed
from watchtower.scheduler import (
    ScannerAlreadyRunning,
    ScannerService,
    build_scheduler,
    scanner_lock,
)
from watchtower.store.db import make_engine, make_sessionmaker, upgrade
from watchtower.store.models import Scan, ScanRequest, Setting, utcnow
from watchtower.store.scan_requests import recover_incomplete

FIXTURES = Path(__file__).parent / "fixtures"
TARGET = "172.28.0.0/24"


def add_request(db: Path, profile: str = "full", picked_up: bool = False) -> int:
    upgrade(db)
    engine = make_engine(db)
    try:
        with make_sessionmaker(engine).begin() as session:
            req = ScanRequest(
                profile=profile,
                requested_at=utcnow(),
                picked_up_at=utcnow() if picked_up else None,
            )
            session.add(req)
            session.flush()
            return req.id
    finally:
        engine.dispose()


def rows(db: Path):
    engine = make_engine(db)
    try:
        with make_sessionmaker(engine)() as session:
            requests = list(session.scalars(select(ScanRequest).order_by(ScanRequest.id)))
            scans = list(session.scalars(select(Scan).order_by(Scan.id)))
            return (
                [(r.id, r.profile, r.picked_up_at, r.scan_id) for r in requests],
                [(s.id, s.profile, s.trigger, s.status) for s in scans],
            )
    finally:
        engine.dispose()


def test_scheduler_has_three_jobs_and_one_worker(tmp_path: Path) -> None:
    pytest.importorskip("apscheduler")
    service = ScannerService(tmp_path / "w.db", fake_dir=FIXTURES)
    scheduler = build_scheduler(service, quick_minutes=5, full_minutes=15)
    jobs = {job.id: job for job in scheduler.get_jobs()}
    assert set(jobs) == {"quick", "full", "scan_requests"}
    assert jobs["quick"].trigger.interval.total_seconds() == 300
    assert jobs["full"].trigger.interval.total_seconds() == 900
    assert jobs["scan_requests"].trigger.interval.total_seconds() == 5
    assert all(job.coalesce and job.max_instances == 1 for job in jobs.values())
    assert scheduler._executors["default"]._pool._max_workers == 1


def test_scheduled_scans_are_saved_as_timer(tmp_path: Path) -> None:
    db = tmp_path / "w.db"
    service = ScannerService(db, fake_dir=FIXTURES)
    service.scheduled_scan("quick")
    service.scheduled_scan("full")
    _, scans = rows(db)
    assert [(profile, trigger, status) for _, profile, trigger, status in scans] == [
        ("quick", "timer", "done"),
        ("full", "timer", "done"),
    ]


def test_request_is_claimed_and_linked_to_full_scan(tmp_path: Path) -> None:
    db = tmp_path / "w.db"
    request_id = add_request(db)
    service = ScannerService(db, fake_dir=FIXTURES)
    service.check_requests()
    requests, scans = rows(db)
    assert requests[0][0] == request_id
    assert requests[0][2] is not None
    assert requests[0][3] == scans[0][0]
    assert scans[0][1:] == ("full", "request", "done")
    service.check_requests()
    assert len(rows(db)[1]) == 1


def test_request_failure_is_recorded_and_next_request_runs(tmp_path: Path) -> None:
    db = tmp_path / "w.db"
    first = add_request(db)
    second = add_request(db)
    calls = 0
    service = ScannerService(db, fake_dir=FIXTURES)

    def flaky(profile: str, trigger: str, request_id: int | None) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("unexpected failure")
        service._run_pipeline(profile, trigger, request_id)

    service._runner = flaky
    service.check_requests()
    service.check_requests()
    requests, scans = rows(db)
    assert [request[0] for request in requests] == [first, second]
    assert all(request[3] is not None for request in requests)
    assert [scan[-1] for scan in scans] == ["failed", "done"]


def test_engine_failure_links_failed_scan(tmp_path: Path) -> None:
    db = tmp_path / "w.db"
    request_id = add_request(db, picked_up=True)

    class BrokenEngine:
        def run(self, profile: str, target: str):
            raise ScanFailed("Nmap failed")

    engine = make_engine(db)
    try:
        with make_sessionmaker(engine).begin() as session:
            session.merge(Setting(key="ownership_confirmed", value="1"))
    finally:
        engine.dispose()
    with pytest.raises(ScanError, match="Nmap failed"):
        run_scan(BrokenEngine(), "full", TARGET, db, trigger="request", request_id=request_id)
    requests, scans = rows(db)
    assert requests[0][3] == scans[0][0]
    assert scans[0][-1] == "failed"


def test_without_consent_request_stays_queued(tmp_path: Path) -> None:
    db = tmp_path / "w.db"
    add_request(db)
    service = ScannerService(db, interface="eth0", consent_check=lambda: False)
    service.check_requests()
    service.scheduled_scan("full")
    requests, scans = rows(db)
    assert requests[0][2] is None
    assert scans == []


def test_scan_does_not_overlap_request(tmp_path: Path) -> None:
    db = tmp_path / "w.db"
    add_request(db)
    started, release = Event(), Event()
    service = ScannerService(db, fake_dir=FIXTURES)

    def slow(profile: str, trigger: str, request_id: int | None) -> None:
        if trigger == "timer":
            started.set()
            assert release.wait(5)
        else:
            service._run_pipeline(profile, trigger, request_id)

    service._runner = slow
    worker = Thread(target=service.scheduled_scan, args=("full",))
    worker.start()
    assert started.wait(5)
    try:
        service.check_requests()
        assert rows(db)[0][0][2] is None
    finally:
        release.set()
        worker.join(timeout=5)
    assert not worker.is_alive()
    service.check_requests()
    assert rows(db)[0][0][3] is not None


def test_restart_recovers_unfinished_requests(tmp_path: Path) -> None:
    db = tmp_path / "w.db"
    add_request(db, picked_up=True)
    assert recover_incomplete(db) == 1
    assert rows(db)[0][0][2] is None


def test_only_one_scanner_can_hold_lock(tmp_path: Path) -> None:
    db = tmp_path / "w.db"
    with scanner_lock(db):
        with pytest.raises(ScannerAlreadyRunning):
            with scanner_lock(db):
                pass


def test_pipeline_failure_does_not_duplicate_failed_scan(tmp_path: Path) -> None:
    db = tmp_path / "w.db"
    add_request(db)
    service = ScannerService(db, fake_dir=FIXTURES)

    class BrokenEngine:
        def run(self, profile: str, target: str):
            raise ScanFailed("Nmap failed")

    engine = make_engine(db)
    try:
        with make_sessionmaker(engine).begin() as session:
            session.merge(Setting(key="ownership_confirmed", value="1"))
    finally:
        engine.dispose()
    service._runner = lambda profile, trigger, request_id: run_scan(
        BrokenEngine(), profile, TARGET, db, trigger=trigger, request_id=request_id
    )
    service.check_requests()
    requests, scans = rows(db)
    assert len(scans) == 1
    assert scans[0][-1] == "failed"
    assert requests[0][3] == scans[0][0]


def test_consent_revoked_after_claim_requeues_request(tmp_path: Path) -> None:
    db = tmp_path / "w.db"
    add_request(db)
    service = ScannerService(db, fake_dir=FIXTURES)
    # A request must stay pending if consent is withdrawn just before execution.
    from watchtower.scheduler import ConsentRequired

    service._runner = lambda profile, trigger, request_id: (_ for _ in ()).throw(
        ConsentRequired("Ownership confirmation required")
    )
    service.check_requests()
    requests, scans = rows(db)
    assert requests[0][2] is None
    assert requests[0][3] is None
    assert scans == []
