"""
Main FastAPI Application Entrypoint.
Project: Ransomware Behavior Detection and Classification via Federated Learning
for Collaborative Threat Intelligence Sharing, Applied to Android Mobile Application Marketplaces
"""

import os
from pathlib import Path
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

from app.core.config import settings
from app.database.init_db import init_database
from datasets.dataset_loader import ensure_datasets_exist

# Import routers
from app.api.auth import router as auth_router
from app.api.apk import router as apk_router
from app.api.behavior import router as behavior_router
from app.api.federated import router as federated_router
from app.api.threat_intelligence import router as threat_intel_router
from app.api.model import router as model_router
from app.api.reports import router as reports_router
from app.api.system import router as system_router
from app.api.simulation import router as simulation_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifecycle events: Database initialization and dataset seeding."""
    print(f"[*] Starting {settings.PROJECT_TITLE}...")
    # Initialize SQLite database with baseline seed data
    init_database()
    # Ensure partitioned datasets exist
    ensure_datasets_exist()
    yield
    print("[*] Shutting down threat defense engine...")

app = FastAPI(
    title=settings.PROJECT_TITLE,
    description="Privacy-Aware Android Ransomware Detection and Collaborative Threat Intelligence Framework using Flower Federated Learning.",
    version=settings.VERSION,
    lifespan=lifespan
)

# CORS Configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://ransomware-behavior-detection1.vercel.app",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_origin_regex=r"https://.*\.vercel\.app",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount API Routers
app.include_router(auth_router, prefix=settings.API_PREFIX)
app.include_router(apk_router, prefix=settings.API_PREFIX)
app.include_router(behavior_router, prefix=settings.API_PREFIX)
app.include_router(federated_router, prefix=settings.API_PREFIX)
app.include_router(threat_intel_router, prefix=settings.API_PREFIX)
app.include_router(model_router, prefix=settings.API_PREFIX)
app.include_router(reports_router, prefix=settings.API_PREFIX)
app.include_router(system_router, prefix=settings.API_PREFIX)
app.include_router(simulation_router, prefix=settings.API_PREFIX)

# Serve Frontend static assets if built
frontend_dist = settings.BASE_DIR / "frontend" / "dist"
if frontend_dist.exists():
    app.mount("/assets", StaticFiles(directory=str(frontend_dist / "assets")), name="assets")

    @app.get("/{full_path:path}")
    async def serve_frontend(full_path: str):
        file_path = frontend_dist / full_path
        if file_path.exists() and file_path.is_file():
            return FileResponse(file_path)
        return FileResponse(frontend_dist / "index.html")
else:
    @app.get("/")
    def index_status():
        return {
            "project": settings.PROJECT_TITLE,
            "status": "API Server Active",
            "documentation": "/docs",
            "frontend": "Run 'npm run dev' inside the frontend/ directory for the React cybersecurity dashboard."
        }
