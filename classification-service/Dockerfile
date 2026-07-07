# ─────────────────────────────────────────────────────────────────────────────
# classification-service Dockerfile
# ─────────────────────────────────────────────────────────────────────────────
# Python 3.11-slim + FastAPI + scikit-learn.
# On first boot the model is trained from synthetic data and cached in
# the /app/models/ directory.  Mount a volume there to persist the model
# across container restarts:
#   docker run -v zt_models:/app/models ...
# ─────────────────────────────────────────────────────────────────────────────

FROM python:3.11-slim AS base

# Avoid .pyc files and enable unbuffered stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# ── System dependencies ───────────────────────────────────────────────────────
# gcc and g++ are required to compile numpy/scikit-learn wheels if not cached.
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        g++ \
    && rm -rf /var/lib/apt/lists/*

# ── Python dependencies ───────────────────────────────────────────────────────
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
 && pip install --no-cache-dir -r requirements.txt

# ── Application code ──────────────────────────────────────────────────────────
COPY . .

# ── Models directory ──────────────────────────────────────────────────────────
# Created here so the container can write the trained model on first run.
RUN mkdir -p /app/models

# ── Expose service port ───────────────────────────────────────────────────────
EXPOSE 8001

# ── Runtime ───────────────────────────────────────────────────────────────────
# Run with 2 uvicorn workers.  Increase --workers for production deployments.
CMD ["uvicorn", "main:app", \
     "--host", "0.0.0.0", \
     "--port", "8001", \
     "--workers", "2", \
     "--log-level", "info"]

# ── Health check ──────────────────────────────────────────────────────────────
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c \
        "import urllib.request; urllib.request.urlopen('http://localhost:8001/health')" \
    || exit 1
