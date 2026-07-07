'use strict';

/**
 * policy-engine/src/db/pool.js
 *
 * PostgreSQL connection pool.
 *
 * Provides a singleton pg.Pool instance configured from environment variables,
 * plus a convenience query() wrapper that checks out a connection, runs the
 * query, and releases the connection back to the pool automatically.
 *
 * Usage:
 *   const { query, pool } = require('./db/pool');
 *   const result = await query('SELECT * FROM trust_events WHERE device_id = $1', [mac]);
 */

const { Pool } = require('pg');
const logger = require('../logger');

// ---------------------------------------------------------------------------
// Pool configuration (sourced from environment)
// ---------------------------------------------------------------------------

const pool = new Pool({
  host: process.env.DB_HOST || 'localhost',
  port: parseInt(process.env.DB_PORT || '5432', 10),
  database: process.env.DB_NAME || 'ztmicroseg',
  user: process.env.DB_USER || 'postgres',
  password: process.env.DB_PASSWORD || 'postgres',

  // Connection pool sizing
  max: parseInt(process.env.DB_POOL_MAX || '10', 10),       // max open connections
  idleTimeoutMillis: 30_000,                                  // close idle connections after 30 s
  connectionTimeoutMillis: 5_000,                             // fail if no connection in 5 s
  allowExitOnIdle: false,                                     // keep pool alive for server lifetime
});

// ── Pool-level event handlers ─────────────────────────────────────────────

pool.on('connect', (client) => {
  logger.debug('New PostgreSQL client connected', {
    host: client.host,
    database: client.database,
  });
});

pool.on('error', (err, client) => {
  logger.error('Unexpected PostgreSQL pool error', {
    error: err.message,
    host: client?.host,
  });
  // Do NOT exit — the pool will attempt to reconnect on next query
});

pool.on('remove', () => {
  logger.debug('PostgreSQL client removed from pool');
});

// ---------------------------------------------------------------------------
// Convenience query wrapper
// ---------------------------------------------------------------------------

/**
 * Execute a parameterised SQL query against the pool.
 *
 * @param {string}  text   — SQL statement with $1, $2, … placeholders
 * @param {any[]}   [params] — Parameter values
 * @returns {Promise<import('pg').QueryResult>}
 */
async function query(text, params) {
  const start = Date.now();
  try {
    const result = await pool.query(text, params);
    const duration = Date.now() - start;
    logger.debug('PostgreSQL query executed', {
      duration_ms: duration,
      rows: result.rowCount,
      // Truncate long queries in logs
      query: text.length > 120 ? text.slice(0, 120) + '…' : text,
    });
    return result;
  } catch (err) {
    logger.error('PostgreSQL query error', {
      error: err.message,
      query: text.slice(0, 120),
    });
    throw err; // Re-throw so callers can handle
  }
}

module.exports = { pool, query };
