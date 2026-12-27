import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import insecure_default_secrets, settings
from app.database import SessionLocal, engine
from app.middleware import SecurityEventMiddleware
from app.ml.live import live_scorer
from app.models import Base
from app.camera_health import StaleCameraScanner
from app.routers import alerts, cameras, correlation, events, graph, ml, network, response, vms_hooks
from app.seed import seed_correlation_if_empty, seed_database_if_empty

logger = logging.getLogger("cyber_analytics")


@asynccontextmanager
async def lifespan(app: FastAPI):
    weak = insecure_default_secrets(settings)
    if settings.demo_mode:
        logger.warning(
            "DEMO_MODE is on: demo VMS routes, keyless ingestion and localhost "
            "X-Forwarded-For are enabled. Set DEMO_MODE=false for a real deployment."
        )
    elif weak:
        raise RuntimeError(
            "Refusing to start with DEMO_MODE=false while these secrets use public "
            f"defaults: {', '.join(n.upper() for n in weak)}"
        )
    # Ensure tables exist
    Base.metadata.create_all(bind=engine)
    # Seed example data into an empty database, for demos only: a real deployment
    # must not show invented alerts.
    if settings.demo_mode and settings.seed_demo_data:
        db = SessionLocal()
        try:
            seed_database_if_empty(db)
            seed_correlation_if_empty(db)
        finally:
            db.close()
    if settings.ml_enabled and settings.ml_pretrained:
        live_scorer.start_pretraining()  # background: load or train the synthetic-data model
    scanner = None
    if settings.camera_scanner_enabled:
        scanner = StaleCameraScanner(settings.camera_scan_interval_seconds)
        scanner.start()
    try:
        yield
    finally:
        if scanner:
            scanner.stop()


app = FastAPI(
    title="Secure VMS Cybersecurity Analytics",
    description="Monitors the surveillance platform itself (identity, access, camera health).",
    version="0.1.0",
    lifespan=lifespan,
)

# In Starlette, middlewares execute in reverse order of addition.
# Adding SecurityEventMiddleware first, then CORSMiddleware last ensures
# CORSMiddleware is the OUTERMOST layer, properly handling OPTIONS preflights
# and attaching CORS headers to all responses.
app.add_middleware(SecurityEventMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"^https?://.*",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(events.router)
app.include_router(alerts.router)
app.include_router(graph.router)
app.include_router(correlation.router)
app.include_router(cameras.router)
app.include_router(network.router)
app.include_router(ml.router)
app.include_router(response.router)
app.include_router(vms_hooks.router)


@app.get("/health")
def health():
    return {"status": "ok", "service": "cyber-analytics"}
