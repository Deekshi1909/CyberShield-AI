"""FastAPI entry point for CyberShield AI."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.config import settings
from app.database.db import init_db
from app.ml.detector import detector
from app.services.pipeline_service import sensor_runner, simulation_runner

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("cybershield.main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Initializing CyberShield AI backend...")
    try:
        init_db()
        logger.info("Database schema initialized.")
    except Exception as exc:
        logger.error("Database initialization failed: %s", exc)

    try:
        detector.load()
        logger.info("ML IDS models loaded successfully.")
    except Exception as exc:
        logger.warning("ML models could not be preloaded: %s", exc)

    yield

    await simulation_runner.stop_task()
    await sensor_runner.stop_sensor()
    logger.info("CyberShield AI backend shutdown complete.")


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Explainable AI-powered, risk-aware SOC with Ethereum audit ledger",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)(:\d+)?$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)
