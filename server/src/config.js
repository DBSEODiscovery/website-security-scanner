import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// Always load server/.env regardless of current working directory
dotenv.config({ path: path.resolve(__dirname, '../.env') });

function parsePositiveInt(value, fallback) {
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function parseOrigins(raw) {
  if (!raw || typeof raw !== 'string') {
    return ['http://localhost:5173'];
  }
  return raw
    .split(',')
    .map((origin) => origin.trim().replace(/\/+$/, ''))
    .filter(Boolean);
}

export const config = {
  port: parsePositiveInt(process.env.PORT, 5000),
  nodeEnv: process.env.NODE_ENV || 'development',
  clientOrigins: parseOrigins(process.env.CLIENT_ORIGINS),
  vtApiKey: (process.env.VT_API_KEY || '').trim(),
  vtRequestsPerMinute: parsePositiveInt(process.env.VT_REQUESTS_PER_MINUTE, 4),
  vtRequestsPerDay: parsePositiveInt(process.env.VT_REQUESTS_PER_DAY, 500),
  wpScanApiToken: (process.env.WPSCAN_API_TOKEN || '').trim(),
  wpScanDailyLimit: parsePositiveInt(process.env.WPSCAN_DAILY_LIMIT, 25),
  requestTimeoutMs: parsePositiveInt(process.env.REQUEST_TIMEOUT_MS, 10_000),
  maxResponseBytes: parsePositiveInt(process.env.MAX_RESPONSE_BYTES, 2 * 1024 * 1024),
  maxRedirects: parsePositiveInt(process.env.MAX_REDIRECTS, 5),
  rateLimitWindowMs: parsePositiveInt(process.env.RATE_LIMIT_WINDOW_MS, 60_000),
  rateLimitMaxRequests: parsePositiveInt(process.env.RATE_LIMIT_MAX_REQUESTS, 30),
};
