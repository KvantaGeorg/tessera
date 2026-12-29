"""ASGI application: wires the routers together and adds the system endpoints."""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from tessera.env import settings
from tessera.routes import (
    checks,
    findings,
    folders,
    github_hooks,
    preferences,
    projects,
    review,
    runs,
)
from tessera.store.session import init_db

_SERVICE_TITLE = "Tessera Engine"

# Registration order is kept stable because ``review`` and ``checks`` share
# the /api/scans prefix.
_ROUTE_MODULES = (
    github_hooks,
    preferences,
    review,
    runs,
    projects,
    checks,
    findings,
    folders,
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    """Make sure the database schema exists before serving requests."""
    init_db()
    yield


app = FastAPI(
    title=_SERVICE_TITLE,
    description="Control plane for Tessera continuous security testing.",
    version="0.2.0",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
for _module in _ROUTE_MODULES:
    app.include_router(_module.router)


@app.get("/", tags=["system"])
def root() -> dict[str, str]:
    # A signpost for anyone who opens the bare API address.
    return {"name": _SERVICE_TITLE, "health": "/health", "docs": "/docs"}


@app.get("/health", tags=["system"])
def health() -> dict[str, str]:
    # Liveness probe; also tells monitors which deployment answered.
    return {
        "status": "ok",
        "service": settings.app_name,
        "environment": settings.environment,
    }
