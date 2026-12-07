'use strict';

/**
 * policy-engine/src/index.js
 *
 * Entry point for the ZT-MicroSeg Policy Engine.
 * Responsibilities:
 *   - Load environment variables
 *   - Initialise PostgreSQL connection pool
 *   - Set up Express application and mount API routes
 *   - Attach WebSocket server to the same HTTP server
 *   - Graceful shutdown on SIGTERM / SIGINT
 */

require('dotenv').config();

const http = require('http');
const express = require('express');
const { pool } = require('./db/pool');
const logger = require('./logger');
const { initWebSocket } = require('./websocket');
const devicesRouter = require('./routes/devices');
const { restoreDeviceState } = require('./auditLog');
const { reconcileEnforcement } = require('./policyEngine');

// ---------------------------------------------------------------------------
// App bootstrap
// ---------------------------------------------------------------------------

const PORT = parseInt(process.env.PORT || '8000', 10);

const app = express();

// Parse JSON request bodies
app.use(express.json());

// Simple request logger (access-log style)
app.use((req, _res, next) => {
  logger.http(`${req.method} ${req.url}`);
  next();
});

// ----- Routes ---------------------------------------------------------------

app.use('/devices', devicesRouter);

// Health / readiness probe
app.get('/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ status: 'ok', db: 'connected', ts: new Date().toISOString() });
  } catch (err) {
    logger.error('Health check DB error', { error: err.message });
    res.status(503).json({ status: 'degraded', db: 'disconnected', error: err.message });
  }
});

// Catch-all 404
app.use((_req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// Global error handler
// eslint-disable-next-line no-unused-vars
app.use((err, _req, res, _next) => {
  logger.error('Unhandled Express error', { error: err.message, stack: err.stack });
  res.status(err.status || 500).json({ error: err.message || 'Internal server error' });
});

// ---------------------------------------------------------------------------
// HTTP + WebSocket server creation
// ---------------------------------------------------------------------------

const server = http.createServer(app);

// Attach WebSocket server — shares the same port as HTTP
const wss = initWebSocket(server);
let reconciliationTimer;
let shuttingDown = false;

async function reconcile() {
  try {
    await reconcileEnforcement();
  } catch (err) {
    logger.warn('OpenFlow reconciliation failed', { error: err.message });
  } finally {
    if (!shuttingDown) reconciliationTimer = setTimeout(reconcile, 15_000);
  }
}

// ---------------------------------------------------------------------------
// Start server & verify DB connectivity
// ---------------------------------------------------------------------------

async function start() {
  await restoreDeviceState();

  server.listen(PORT, () => {
    logger.info(`Policy Engine listening on port ${PORT}`);
    void reconcile();
  });
}

// ---------------------------------------------------------------------------
// Graceful shutdown
// ---------------------------------------------------------------------------

async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  clearTimeout(reconciliationTimer);
  logger.info(`Received ${signal} — shutting down gracefully`);
  wss.close();
  for (const client of wss.clients) client.terminate();

  // Stop accepting new HTTP connections
  server.close(async () => {
    logger.info('HTTP server closed');
    try {
      await pool.end();
      logger.info('PostgreSQL pool closed');
    } catch (err) {
      logger.error('Error closing PostgreSQL pool', { error: err.message });
    }
    process.exit(0);
  });

  // Force exit after 10 s if graceful shutdown hangs
  setTimeout(() => {
    logger.error('Forced shutdown after timeout');
    process.exit(1);
  }, 10_000);
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

// Unhandled promise rejections — log but don't crash in production
process.on('unhandledRejection', (reason, promise) => {
  logger.error('Unhandled promise rejection', { reason, promise });
});

start().catch((err) => {
  logger.error('Failed to restore policy state on startup', { error: err.message });
  process.exit(1);
});
