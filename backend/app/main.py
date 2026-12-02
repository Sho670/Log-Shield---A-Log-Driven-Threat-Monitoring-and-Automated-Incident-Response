"""
LogSHIELD backend entrypoint.

Creates the FastAPI app, wires up middleware (CORS, secure headers),
mounts the v1 API router, ensures tables exist on startup (replace with
Alembic migrations for production rollout), and starts the live syslog
receiver so target servers can forward logs in real time.
"""
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import api_router
from app.core.config import settings
from app.db.database import Base, engine
from app.db import models  # noqa: F401  (ensures models are registered on Base)
from app.services.syslog_receiver import syslog_receiver

app = FastAPI(
    title=settings.APP_NAME,
    description="AI-Powered Log Monitoring, Threat Detection & Incident Response Platform",
    version="0.1.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
)

# --- CORS ---
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# --- Secure headers middleware ---
@app.middleware("http")
async def add_secure_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    return response


@app.on_event("startup")
async def on_startup():
    # Dev-convenience table creation. Use Alembic migrations in production.
    Base.metadata.create_all(bind=engine)
    await syslog_receiver.start()


@app.on_event("shutdown")
async def on_shutdown():
    await syslog_receiver.stop()


app.include_router(api_router, prefix=settings.API_V1_PREFIX)


@app.get("/")
def root():
    return {"service": settings.APP_NAME, "status": "running", "docs": "/api/docs"}
