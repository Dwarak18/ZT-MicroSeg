# syntax=docker/dockerfile:1
# policy-engine/Dockerfile
#
# Multi-stage build for the ZT-MicroSeg Policy Engine.
# Stage 1: install production dependencies
# Stage 2: copy artefacts into a minimal runtime image

# ── Stage 1: dependency installation ─────────────────────────────────────────
FROM node:20-alpine AS deps

WORKDIR /app

# Copy only manifests first to leverage Docker layer cache
COPY package.json package-lock.json ./

# Install ONLY production dependencies (no devDependencies in image)
RUN npm ci --omit=dev --no-audit --no-fund

# ── Stage 2: runtime image ────────────────────────────────────────────────────
FROM node:20-alpine AS runtime

# Run as non-root for security
RUN addgroup -S ztmicroseg && adduser -S -G ztmicroseg ztmicroseg

WORKDIR /app

# Copy installed node_modules from deps stage
COPY --from=deps /app/node_modules ./node_modules

# Copy application source
COPY src/ ./src/
COPY package.json ./

# Ensure correct ownership
RUN chown -R ztmicroseg:ztmicroseg /app

USER ztmicroseg

# Policy Engine HTTP + WebSocket port
EXPOSE 8000

# Healthcheck — calls the /health endpoint
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
  CMD wget -qO- http://localhost:8000/health || exit 1

# Start the server
CMD ["node", "src/index.js"]
