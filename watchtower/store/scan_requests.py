"""Database operations for scheduled scan requests."""

from pathlib import Path

from sqlalchemy import select

from watchtower.store.db import make_engine, make_sessionmaker
from watchtower.store.models import Scan, ScanRequest, utcnow


def claim_next(db_path: str | Path) -> tuple[int, str] | None:
    engine = make_engine(db_path)
    try:
        with make_sessionmaker(engine).begin() as session:
            req = session.scalar(
                select(ScanRequest)
                .where(ScanRequest.picked_up_at.is_(None))
                .order_by(ScanRequest.requested_at, ScanRequest.id)
                .limit(1)
            )
            if req is None:
                return None
            req.picked_up_at = utcnow()
            return req.id, req.profile
    finally:
        engine.dispose()


def requeue(db_path: str | Path, request_id: int) -> None:
    engine = make_engine(db_path)
    try:
        with make_sessionmaker(engine).begin() as session:
            req = session.get(ScanRequest, request_id)
            if req is not None and req.scan_id is None:
                req.picked_up_at = None
    finally:
        engine.dispose()


def recover_incomplete(db_path: str | Path) -> int:
    engine = make_engine(db_path)
    try:
        with make_sessionmaker(engine).begin() as session:
            pending = session.scalars(
                select(ScanRequest).where(
                    ScanRequest.picked_up_at.is_not(None), ScanRequest.scan_id.is_(None)
                )
            ).all()
            for req in pending:
                req.picked_up_at = None
            return len(pending)
    finally:
        engine.dispose()


def record_unexpected_failure(
    db_path: str | Path,
    profile: str,
    subnet: str,
    trigger: str,
    error: str,
    request_id: int | None = None,
) -> int:
    engine = make_engine(db_path)
    try:
        with make_sessionmaker(engine).begin() as session:
            if request_id is not None:
                req = session.get(ScanRequest, request_id)
                if req is None:
                    raise ValueError(f"Unknown scan request {request_id}")
                if req.scan_id is not None:
                    return req.scan_id
            now = utcnow()
            scan = Scan(
                profile=profile,
                trigger=trigger,
                subnet=subnet,
                started_at=now,
                finished_at=now,
                status="failed",
                error=error[:2000],
            )
            session.add(scan)
            session.flush()
            if request_id is not None:
                req.scan_id = scan.id
            return scan.id
    finally:
        engine.dispose()
