'use strict';

/**
 * policy-engine/src/websocket.js
 *
 * WebSocket server manager for the ZT-MicroSeg Policy Engine.
 *
 * Features:
 *   - Attaches a ws.Server to the existing HTTP server (shared port)
 *   - Maintains a Set of active WebSocket connections
 *   - Broadcasts JSON payloads to all connected clients
 *   - Implements ping / pong keepalive to detect and clean up dead connections
 *   - Sends a welcome handshake to newly connected clients
 */

const { WebSocketServer, OPEN } = require('ws');
const logger = require('./logger');

// ---------------------------------------------------------------------------
// Module state
// ---------------------------------------------------------------------------

/** @type {Set<import('ws').WebSocket>} */
const clients = new Set();

/** @type {WebSocketServer|null} */
let wss = null;

// Keepalive interval — send a ping every 30 s
const PING_INTERVAL_MS = 30_000;

// ---------------------------------------------------------------------------
// Exported functions
// ---------------------------------------------------------------------------

/**
 * Initialise and attach a WebSocket server to an existing HTTP server instance.
 * Must be called once before any broadcasts.
 *
 * @param {import('http').Server} httpServer
 * @returns {WebSocketServer}
 */
function initWebSocket(httpServer) {
  wss = new WebSocketServer({ server: httpServer, path: '/ws' });

  logger.info('WebSocket server initialised on path /ws');

  // ── Connection handler ────────────────────────────────────────────────────
  wss.on('connection', (ws, req) => {
    const remoteAddr = req.socket.remoteAddress;
    logger.info('WebSocket client connected', { remoteAddr });

    // Mark alive for keepalive
    ws.isAlive = true;
    clients.add(ws);

    // Welcome message
    _send(ws, {
      type: 'CONNECTED',
      ts: new Date().toISOString(),
      message: 'ZT-MicroSeg Policy Engine WebSocket stream',
    });

    // Pong handler — client responded to our ping
    ws.on('pong', () => {
      ws.isAlive = true;
    });

    // Message handler — clients can send control messages
    ws.on('message', (raw) => {
      try {
        const msg = JSON.parse(raw.toString());
        logger.debug('WebSocket message received', { remoteAddr, msg });
        // Echo an ack for any client-sent message
        _send(ws, { type: 'ACK', ts: new Date().toISOString(), ref: msg.type });
      } catch {
        logger.warn('Received non-JSON WebSocket message', { remoteAddr });
      }
    });

    // Close / error cleanup
    ws.on('close', (code, reason) => {
      clients.delete(ws);
      logger.info('WebSocket client disconnected', {
        remoteAddr,
        code,
        reason: reason.toString(),
        remaining: clients.size,
      });
    });

    ws.on('error', (err) => {
      logger.error('WebSocket client error', { remoteAddr, error: err.message });
      clients.delete(ws);
    });
  });

  wss.on('error', (err) => {
    logger.error('WebSocket server error', { error: err.message });
  });

  // ── Keepalive heartbeat ───────────────────────────────────────────────────
  const heartbeat = setInterval(() => {
    for (const ws of clients) {
      if (!ws.isAlive) {
        // Connection is dead — terminate
        logger.warn('WebSocket keepalive timeout — terminating dead connection');
        clients.delete(ws);
        ws.terminate();
        continue;
      }
      ws.isAlive = false;
      ws.ping();
    }
  }, PING_INTERVAL_MS);

  // Clean up heartbeat when the WebSocket server closes
  wss.on('close', () => {
    clearInterval(heartbeat);
    logger.info('WebSocket server closed; heartbeat stopped');
  });

  return wss;
}

/**
 * Broadcast a JSON payload to all currently connected WebSocket clients.
 * Clients whose connections are not in OPEN state are silently skipped.
 *
 * @param {object} data — JSON-serialisable payload
 */
function broadcast(data) {
  if (clients.size === 0) return; // Nothing to do

  const payload = JSON.stringify(data);
  let sent = 0;
  let errors = 0;

  for (const ws of clients) {
    if (ws.readyState === OPEN) {
      try {
        ws.send(payload);
        sent++;
      } catch (err) {
        errors++;
        logger.error('Failed to send WebSocket message to client', { error: err.message });
        clients.delete(ws);
      }
    }
  }

  if (sent > 0) {
    logger.debug('WebSocket broadcast', { type: data.type, clients_sent: sent, errors });
  }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/**
 * Send a JSON message to a single WebSocket client.
 * Errors are logged and suppressed.
 *
 * @param {import('ws').WebSocket} ws
 * @param {object} data
 */
function _send(ws, data) {
  if (ws.readyState !== OPEN) return;
  try {
    ws.send(JSON.stringify(data));
  } catch (err) {
    logger.error('_send failed', { error: err.message });
  }
}

/**
 * Return the current number of connected clients (useful for metrics).
 * @returns {number}
 */
function clientCount() {
  return clients.size;
}

module.exports = { initWebSocket, broadcast, clientCount };
