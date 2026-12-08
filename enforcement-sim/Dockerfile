# Dockerfile for Ryu SDN Controller (ZT-MicroSeg Control Plane)
# NOTE: Mininet itself cannot run in Docker and must be run on a Linux host/WSL2.
# This image runs the Ryu Controller, exposing the OpenFlow port (6653) and REST API (8080).

FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libffi-dev \
    libssl-dev \
    libxml2-dev \
    libxslt1-dev \
    zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install
COPY requirements.txt .
RUN pip install --no-cache-dir setuptools==67.6.1 wheel \
    && pip install --no-cache-dir --no-build-isolation -r requirements.txt

# Copy source code
COPY controller/ ./controller/
COPY run_controller.py ./

# Expose ports:
# 6653: OpenFlow Switch Listener
# 8080: Ryu REST API
EXPOSE 6653 8080

# Run Ryu Manager
CMD ["python", "run_controller.py", "controller/zt_controller.py", "ryu.app.ofctl_rest", "--wsapi-port", "8080", "--ofp-tcp-listen-port", "6653"]
