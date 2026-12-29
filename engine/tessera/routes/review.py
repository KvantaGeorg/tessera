"""Endpoint that runs the AI review of a finished scan when asked to."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from tessera.review.analyst import AnalysisAgentError, AnalysisValidationError
from tessera.review.fixes import run_analysis
from tessera.review.gateway import GatewayError
from tessera.routes.preferences import require_settings_token
from tessera.store.schema import ScanRun
from tessera.store.session import get_db

router = APIRouter(prefix="/api/scans", tags=["analysis"])


def _agent_failure_status(problem: AnalysisAgentError) -> int:
    """503 when no agent is set up at all, otherwise the request was at fault."""
    return 503 if "not configured" in str(problem) else 400


@router.post("/{scan_id}/analyze", dependencies=[Depends(require_settings_token)])
def analyze_scan_run(scan_id: int, db: Session = Depends(get_db)) -> dict:
    if db.get(ScanRun, scan_id) is None:
        raise HTTPException(status_code=404, detail="Scan run not found")
    try:
        return run_analysis(db, scan_id)
    except (AnalysisValidationError, GatewayError) as upstream:
        # The agent or the gateway answered, but not with something usable.
        raise HTTPException(status_code=502, detail=str(upstream)) from upstream
    except AnalysisAgentError as problem:
        raise HTTPException(
            status_code=_agent_failure_status(problem), detail=str(problem)
        ) from problem
