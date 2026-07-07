'use strict';

/**
 * policy-engine/src/logger.js
 *
 * Shared Winston logger instance used throughout the service.
 */

const { createLogger, format, transports } = require('winston');

const { combine, timestamp, printf, colorize, errors } = format;

const logFormat = printf(({ level, message, timestamp: ts, stack, ...meta }) => {
  const base = `${ts} [${level}] ${message}`;
  const metaStr = Object.keys(meta).length ? ' ' + JSON.stringify(meta) : '';
  return stack ? `${base}\n${stack}${metaStr}` : `${base}${metaStr}`;
});

const logger = createLogger({
  level: process.env.LOG_LEVEL || 'info',
  format: combine(
    errors({ stack: true }),
    timestamp({ format: 'YYYY-MM-DDTHH:mm:ss.SSSZ' }),
    logFormat,
  ),
  transports: [
    new transports.Console({
      format: combine(
        colorize({ all: true }),
        errors({ stack: true }),
        timestamp({ format: 'YYYY-MM-DDTHH:mm:ss.SSSZ' }),
        logFormat,
      ),
    }),
  ],
});

module.exports = logger;
