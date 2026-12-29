"""Endpoints under /api/agent-runs: a read-only log of agent gateway requests."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from tessera.env import settings
from tessera.routes.preferences import require_settings_token
from tessera.routes.shapes import iso
from tessera.store.schema import GatewayRun, ScanRun
from tessera.store.session import get_db

router = APIRouter(
    prefix="/api/agent-runs",
    tags=["agents"],
    dependencies=[Depends(require_settings_token)],
)

_PREVIEW_CHARS = 1200


def _elapsed_seconds(run: GatewayRun) -> float | None:
    """Wall-clock duration, known only once the run has both ends recorded."""
    if run.started_at is None or run.finished_at is None:
        return None
    return round((run.finished_at - run.started_at).total_seconds(), 2)


def _run_card(run: GatewayRun) -> dict:
    extras = run.meta_json or {}
    scan = run.scan_run
    project = scan.repository
    return {
        "id": run.id,
        "run_id": run.run_id,
        "session_id": run.session_id,
        "session_key": run.session_key,
        "status": run.status,
        "kind": extras.get("kind", "analysis"),
        "security_plugin": extras.get("security_plugin"),
        "subagent_count": int(extras.get("subagent_count", 0)),
        "model": run.model,
        "error": run.error,
        "output_preview": (run.output or "")[:_PREVIEW_CHARS],
        "duration_seconds": _elapsed_seconds(run),
        "created_at": iso(run.created_at),
        "started_at": iso(run.started_at),
        "finished_at": iso(run.finished_at),
        "gateway_dashboard_url": settings.gateway_dashboard_url or None,
        "scan": {
            "id": scan.id,
            "commit_sha": scan.commit_sha,
            "status": scan.status,
            "scan_profile": scan.scan_profile,
        },
        "repository": {"id": project.id, "full_name": project.full_name},
    }


@router.get("")
def list_agent_runs(
    scan_id: int | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> list[dict]:
    with_context = joinedload(GatewayRun.scan_run).joinedload(ScanRun.repository)
    query = select(GatewayRun).options(with_context)
    if scan_id is not None:
        query = query.where(GatewayRun.scan_run_id == scan_id)
    newest_first = query.order_by(GatewayRun.id.desc()).limit(limit)
    return [_run_card(run) for run in db.scalars(newest_first).all()]


@router.get("/{agent_run_id}")
def get_agent_run(agent_run_id: int, db: Session = Depends(get_db)) -> dict:
    run = db.get(GatewayRun, agent_run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Agent run not found")
    return {**_run_card(run), "output": run.output, "meta": run.meta_json or {}}
