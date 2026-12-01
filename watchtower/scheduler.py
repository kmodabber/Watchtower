"""WT-72: periodic scans and queued Scan Now requests."""

from __future__ import annotations

import fcntl
import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock

from watchtower.pipeline import ScanError, run_scan
from watchtower.scanner.scan_engine import FakeEngine, NmapEngine
from watchtower.store.db import make_engine, make_sessionmaker, upgrade
from watchtower.store.models import Setting
from watchtower.store.scan_requests import (
    claim_next,
    record_unexpected_failure,
    recover_incomplete,
    requeue,
)

log = logging.getLogger(__name__)
LAB_TARGET = "172.28.0.0/24"


class ScannerAlreadyRunning(RuntimeError):
    """Another scanner is using this database."""


class ConsentRequired(RuntimeError):
    """Ownership confirmation is required for a real scan."""


@contextmanager
def scanner_lock(db_path: str | Path) -> Iterator[None]:
    lock_path = Path(f"{Path(db_path).resolve()}.scanner.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+") as lock_file:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ScannerAlreadyRunning(f"Scanner already active for {db_path}") from exc
        try:
            yield
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def has_consent(db_path: str | Path) -> bool:
    engine = make_engine(db_path)
    try:
        with make_sessionmaker(engine)() as session:
            consent = session.get(Setting, "ownership_confirmed")
            return consent is not None and consent.value == "1"
    finally:
        engine.dispose()


class ScannerService:
    def __init__(
        self,
        db_path: str | Path,
        *,
        interface: str | None = None,
        fake_dir: str | Path | None = None,
        webhook_url: str = "",
        dashboard_url: str = "",
        runner: Callable[[str, str, int | None], None] | None = None,
        consent_check: Callable[[], bool] | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.interface = interface
        self.fake_dir = Path(fake_dir) if fake_dir is not None else None
        self.webhook_url = webhook_url
        self.dashboard_url = dashboard_url
        self._mutex = Lock()
        self._runner = runner if runner is not None else self._run_pipeline
        self._consent_check = consent_check or (lambda: has_consent(self.db_path))

    def _allowed(self) -> bool:
        return self.fake_dir is not None or self._consent_check()

    def _run_pipeline(self, profile: str, trigger: str, request_id: int | None) -> None:
        if self.fake_dir is not None:
            engine = FakeEngine(self.fake_dir)
            subnet = LAB_TARGET
            webhook_url = dashboard_url = ""
        else:
            from watchtower.scanner.guardrail import scan_scope

            if not self._consent_check():
                raise ConsentRequired("Ownership confirmation is required")
            if self.interface is None:
                raise ValueError("Scanner interface is not configured")
            network, own_ip = scan_scope(self.interface)
            engine = NmapEngine(exclude_ip=str(own_ip))
            subnet = str(network)
            webhook_url = self.webhook_url
            dashboard_url = self.dashboard_url
        report = run_scan(
            engine,
            profile,
            subnet,
            self.db_path,
            trigger=trigger,
            webhook_url=webhook_url,
            dashboard_url=dashboard_url,
            request_id=request_id,
        )
        log.info("%s %s scan stored as %s", trigger, profile, report.scan_id)

    def _failure_subnet(self) -> str:
        return LAB_TARGET if self.fake_dir is not None else "unknown"

    def _execute(self, profile: str, trigger: str, request_id: int | None) -> None:
        try:
            self._runner(profile, trigger, request_id)
        except ConsentRequired:
            if request_id is not None:
                requeue(self.db_path, request_id)
            log.warning("Waiting for ownership consent")
        except ScanError as exc:
            if type(exc).__name__ == "NoConsent":
                if request_id is not None:
                    requeue(self.db_path, request_id)
                log.warning("Waiting for ownership consent")
            else:
                log.warning("%s %s scan failed: %s", trigger, profile, exc)
                if request_id is not None:
                    try:
                        record_unexpected_failure(
                            self.db_path,
                            profile,
                            self._failure_subnet(),
                            trigger,
                            str(exc),
                            request_id,
                        )
                    except Exception:
                        log.exception("Could not link failed scan request")
        except Exception as exc:
            log.exception("Unexpected %s %s scan failure", trigger, profile)
            try:
                record_unexpected_failure(
                    self.db_path,
                    profile,
                    self._failure_subnet(),
                    trigger,
                    str(exc),
                    request_id,
                )
            except Exception:
                log.exception("Could not store failed scan")

    def scheduled_scan(self, profile: str) -> None:
        try:
            allowed = self._allowed()
        except Exception:
            log.exception("Could not check scan consent")
            return
        if not allowed:
            log.info("Skipping %s scan: waiting for ownership consent", profile)
            return
        if not self._mutex.acquire(blocking=False):
            log.info("Skipping %s scan: another scan is running", profile)
            return
        try:
            self._execute(profile, "timer", None)
        finally:
            self._mutex.release()

    def check_requests(self) -> None:
        try:
            if not self._allowed():
                return
        except Exception:
            log.exception("Could not check scan consent")
            return
        if not self._mutex.acquire(blocking=False):
            return
        try:
            pending = claim_next(self.db_path)
            if pending is not None:
                request_id, profile = pending
                self._execute(profile, "request", request_id)
        finally:
            self._mutex.release()


def build_scheduler(
    service: ScannerService,
    *,
    quick_minutes: int = 5,
    full_minutes: int = 15,
):
    from apscheduler.executors.pool import ThreadPoolExecutor
    from apscheduler.schedulers.blocking import BlockingScheduler

    if quick_minutes < 1 or full_minutes < 1:
        raise ValueError("Scan intervals must be positive")
    scheduler = BlockingScheduler(
        executors={"default": ThreadPoolExecutor(max_workers=1)},
        job_defaults={"coalesce": True, "max_instances": 1, "misfire_grace_time": None},
    )
    job_options = {"coalesce": True, "max_instances": 1, "misfire_grace_time": None}
    scheduler.add_job(
        service.scheduled_scan,
        "interval",
        minutes=quick_minutes,
        args=["quick"],
        id="quick",
        **job_options,
    )
    scheduler.add_job(
        service.scheduled_scan,
        "interval",
        minutes=full_minutes,
        args=["full"],
        id="full",
        **job_options,
    )
    scheduler.add_job(
        service.check_requests,
        "interval",
        seconds=5,
        id="scan_requests",
        next_run_time=datetime.now(UTC),
        **job_options,
    )
    return scheduler


def run_scanner(
    *,
    config_path: str | None = None,
    db_path: str | None = None,
    fake_dir: str | None = None,
) -> None:
    if fake_dir is not None:
        from watchtower.store.db import DEFAULT_DB_PATH

        database = Path(db_path) if db_path else DEFAULT_DB_PATH
        service = ScannerService(database, fake_dir=fake_dir)
        quick_minutes, full_minutes = 5, 15
    else:
        from watchtower.config import load_config

        config = load_config(config_path)
        database = Path(db_path) if db_path else config.db_path
        service = ScannerService(
            database,
            interface=config.interface,
            webhook_url=config.discord_webhook,
            dashboard_url=config.dashboard_url,
        )
        quick_minutes = config.quick_interval_min
        full_minutes = config.full_interval_min

    with scanner_lock(database):
        upgrade(database)
        recovered = recover_incomplete(database)
        if recovered:
            log.warning("Requeued %d interrupted scan requests", recovered)
        scheduler = build_scheduler(service, quick_minutes=quick_minutes, full_minutes=full_minutes)
        log.info("Scanner started: quick every %dm, full every %dm", quick_minutes, full_minutes)
        try:
            scheduler.start()
        except (KeyboardInterrupt, SystemExit):
            log.info("Scanner stopped")
