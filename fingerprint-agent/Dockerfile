# ─────────────────────────────────────────────────────────────────────────────
# fingerprint-agent Dockerfile
# ─────────────────────────────────────────────────────────────────────────────
# Python 3.11-slim keeps the image small while providing all required headers.
# libpcap-dev is needed by Scapy for live packet capture.
# ─────────────────────────────────────────────────────────────────────────────

FROM python:3.11-slim AS base

# Avoid .pyc files and enable unbuffered stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# ── System dependencies ───────────────────────────────────────────────────────
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap-dev \
        libpcap0.8 \
        tcpdump \
    && rm -rf /var/lib/apt/lists/*

# ── Python dependencies ───────────────────────────────────────────────────────
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
 && pip install --no-cache-dir -r requirements.txt

# ── Application code ──────────────────────────────────────────────────────────
COPY . .

# ── Runtime configuration ─────────────────────────────────────────────────────
# The agent runs as root so Scapy can open raw sockets.
# For production consider using Linux capabilities (NET_RAW, NET_ADMIN)
# instead:  --cap-add=NET_RAW --cap-add=NET_ADMIN
# ─────────────────────────────────────────────────────────────────────────────

# Default: live capture on eth0.
# Override with: docker run ... --pcap-file /data/capture.pcap
CMD ["python", "main.py", "--interface", "eth0"]

# Health probe (best-effort; the agent has no HTTP server)
HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD python -c "import fingerprinter; print('ok')" || exit 1
