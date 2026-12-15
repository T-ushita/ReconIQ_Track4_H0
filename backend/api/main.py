"""ReconIQ FastAPI application entry point."""

from contextlib import asynccontextmanager

from fastapi import FastAPI

from backend.api.routes.health import router as health_router
from backend.api.routes.reports import router as reports_router
from backend.api.routes.scans import router as scans_router
from backend.api.routes.sessions import router as sessions_router
from backend.services.monitored_sites import init_monitored_table
from backend.services.scan_session import init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    init_monitored_table()
    yield


app = FastAPI(
    title="ReconIQ",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(scans_router)
app.include_router(reports_router)
app.include_router(health_router)
app.include_router(sessions_router)
