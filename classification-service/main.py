"""
classification-service/main.py
────────────────────────────────
FastAPI application entry point for the ZT-MicroSeg classification-service.

Endpoints
─────────
  POST /classify   Accept a FeatureVector JSON body, run the two-layer
                   classification pipeline, return ClassificationResult.
  GET  /health     Liveness probe — returns 200 when the service is ready.

Lifecycle
─────────
  startup  : load (or train) the ML model via load_pipeline()
  shutdown : nothing to clean up (model is stateless after load)
"""

from __future__ import annotations

import logging
import os
import sys
from contextlib import asynccontextmanager
from typing import AsyncGenerator

import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse

load_dotenv()

# ── Logging ───────────────────────────────────────────────────────────────────
_LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level   = getattr(logging, _LOG_LEVEL, logging.INFO),
    format  = "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt = "%Y-%m-%dT%H:%M:%S",
    stream  = sys.stdout,
)
logger = logging.getLogger("classification-service")

# ── Local imports ─────────────────────────────────────────────────────────────
from classifier.pipeline import classify, load_pipeline
from schemas             import ClassificationResult, FeatureVector


# ── Application lifespan ──────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Load the ML model once at startup; nothing to release on shutdown."""
    logger.info("classification-service starting up — loading pipeline...")
    try:
        load_pipeline()
        logger.info("Pipeline loaded successfully.")
    except Exception as exc:
        logger.critical("Failed to load pipeline: %s", exc, exc_info=True)
        # Let the process start but mark as unhealthy
        app.state.healthy = False
    else:
        app.state.healthy = True

    yield

    logger.info("classification-service shutting down.")


# ── FastAPI application ───────────────────────────────────────────────────────

app = FastAPI(
    title       = "ZT-MicroSeg Classification Service",
    description = (
        "Two-layer device classification: DHCP rule-based lookup followed "
        "by a Random Forest ML classifier.  Accepts feature vectors from the "
        "fingerprint-agent and returns device_type + confidence."
    ),
    version     = "1.0.0",
    lifespan    = lifespan,
)


# ── Exception handlers ────────────────────────────────────────────────────────

@app.exception_handler(Exception)
async def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.error("Unhandled exception on %s: %s", request.url.path, exc, exc_info=True)
    return JSONResponse(
        status_code = status.HTTP_500_INTERNAL_SERVER_ERROR,
        content     = {"detail": "Internal server error", "error": str(exc)},
    )


# ── Routes ────────────────────────────────────────────────────────────────────

@app.post(
    "/classify",
    response_model       = ClassificationResult,
    status_code          = status.HTTP_200_OK,
    summary              = "Classify a device from its feature vector",
    response_description = "Classification result with device_type, confidence, and method",
)
async def classify_device(feature_vector: FeatureVector) -> ClassificationResult:
    """
    Accepts the JSON feature vector emitted by the fingerprint-agent,
    runs the two-layer classification pipeline, and returns the result.

    **Rule-based** (DHCP fingerprint + hostname regex) runs first.
    If confidence ≥ threshold the result is returned immediately.
    Otherwise the **Random Forest ML** classifier runs and the result
    with the higher confidence is returned.
    """
    if not getattr(app.state, "healthy", True):
        raise HTTPException(
            status_code = status.HTTP_503_SERVICE_UNAVAILABLE,
            detail      = "Classifier pipeline is not loaded.",
        )

    logger.info(
        "POST /classify — device_id=%s src_ip=%s",
        feature_vector.device_id,
        feature_vector.src_ip,
    )

    try:
        # Convert Pydantic model → plain dict for the pipeline
        fv_dict = feature_vector.model_dump()
        result  = classify(fv_dict)

        logger.info(
            "Classified device_id=%s as %s (confidence=%.3f, method=%s)",
            result["device_id"],
            result["device_type"],
            result["confidence"],
            result["method"],
        )
        return ClassificationResult(**result)

    except RuntimeError as exc:
        logger.error("Pipeline runtime error: %s", exc)
        raise HTTPException(
            status_code = status.HTTP_503_SERVICE_UNAVAILABLE,
            detail      = str(exc),
        ) from exc
    except Exception as exc:  # noqa: BLE001
        logger.error("Classification failed: %s", exc, exc_info=True)
        raise HTTPException(
            status_code = status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail      = f"Classification error: {exc}",
        ) from exc


@app.get(
    "/health",
    status_code          = status.HTTP_200_OK,
    summary              = "Liveness / readiness probe",
    response_description = "Service health status",
)
async def health_check() -> dict:
    """
    Lightweight health check used by Docker HEALTHCHECK, Kubernetes
    liveness probes, and load-balancer readiness checks.

    Returns HTTP 200 with ``{"status": "ok"}`` when the pipeline is loaded,
    or HTTP 503 when startup failed.
    """
    if not getattr(app.state, "healthy", True):
        raise HTTPException(
            status_code = status.HTTP_503_SERVICE_UNAVAILABLE,
            detail      = "Service is starting or pipeline failed to load.",
        )
    return {"status": "ok", "service": "classification-service", "version": "1.0.0"}


# ── Dev-server entry point ────────────────────────────────────────────────────

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host       = "0.0.0.0",
        port       = 8001,
        log_level  = _LOG_LEVEL.lower(),
        reload     = False,
    )
