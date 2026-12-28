import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import cors from 'cors';
import express from 'express';
import rateLimit from 'express-rate-limit';
import { config } from './config.js';
import { runScan } from './scanner/runScan.js';
import { applyVtQueueLimits } from './scanner/virusTotal.js';
import { validateUrlWithDns, ValidationError } from './security/urlValidator.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const clientDist = path.resolve(__dirname, '../../client/dist');

applyVtQueueLimits({
  maxPerMinute: config.vtRequestsPerMinute,
  maxPerDay: config.vtRequestsPerDay,
});

const app = express();

// Trust the first proxy hop (required on Render for accurate req.ip rate limiting)
if (config.nodeEnv === 'production') {
  app.set('trust proxy', 1);
}

// Hide framework fingerprint header and add basic API hardening headers
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});

// Strict CORS: configured frontend origins, plus same-host origin when this server also serves the UI.
app.use((req, res, next) => {
  cors({
    origin(origin, callback) {
      if (!origin) return callback(null, true);
      const normalized = origin.replace(/\/+$/, '');
      if (config.clientOrigins.includes(normalized)) {
        return callback(null, true);
      }
      const host = String(req.headers.host || '').trim();
      if (host && (normalized === `https://${host}` || normalized === `http://${host}`)) {
        return callback(null, true);
      }
      return callback(new Error(`Origin ${origin} is not allowed by CORS policy.`));
    },
    methods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: ['Content-Type'],
    maxAge: 600,
  })(req, res, next);
});

app.use(express.json({ limit: '16kb' }));

// Per-IP API rate limiting
const apiLimiter = rateLimit({
  windowMs: config.rateLimitWindowMs,
  max: config.rateLimitMaxRequests,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: 'RATE_LIMITED',
    message: 'Too many requests from this IP. Please wait a minute and try again.',
  },
});
app.use('/api/', apiLimiter);

// Health endpoint (also used by frontend to detect Render cold start wake-up)
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'website-security-scanner-server',
    phase: 7,
    version: '1.0.0',
    timestamp: new Date().toISOString(),
  });
});

// Stricter per-IP rate limit for live scans
const scanLimiter = rateLimit({
  windowMs: 60_000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: 'SCAN_RATE_LIMITED',
    message: 'Too many scans started from this IP. Please wait a minute and try again.',
  },
});

function writeSseEvent(res, event, data) {
  if (res.writableEnded || res.destroyed) return;
  res.write(`event: ${event}\n`);
  res.write(`data: ${JSON.stringify(data)}\n\n`);
}

// Phase 2 endpoint: live Server-Sent Events passive scan stream
app.get('/api/scan/stream', scanLimiter, async (req, res) => {
  const rawUrl = typeof req.query.url === 'string' ? req.query.url : '';

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();

  let aborted = false;
  req.on('close', () => {
    aborted = true;
  });

  // Periodic comment heartbeat to keep proxies from closing idle SSE streams
  const heartbeat = setInterval(() => {
    if (!res.writableEnded && !res.destroyed) {
      res.write(': heartbeat\n\n');
    }
  }, 15_000);

  try {
    await runScan(rawUrl, {
      emit: (event, payload) => writeSseEvent(res, event, payload),
      isAborted: () => aborted,
      requestTimeoutMs: config.requestTimeoutMs,
      maxResponseBytes: config.maxResponseBytes,
      maxRedirects: config.maxRedirects,
      vtApiKey: config.vtApiKey,
      wpScanApiToken: config.wpScanApiToken,
      wpScanDailyLimit: config.wpScanDailyLimit,
    });
  } catch (err) {
    writeSseEvent(res, 'scan_error', {
      code: 'SCAN_FAILED',
      message: err?.message || 'Unexpected error while running the scan.',
    });
  } finally {
    clearInterval(heartbeat);
    if (!res.writableEnded) {
      writeSseEvent(res, 'done', { finished: true });
      res.end();
    }
  }
});

// Phase 1 endpoint: validate URL syntax + DNS/SSRF check without fetching target content
app.post('/api/validate', async (req, res) => {
  const rawUrl = req.body?.url;
  try {
    const result = await validateUrlWithDns(rawUrl);
    return res.json({
      valid: true,
      url: result.href,
      protocol: result.protocol,
      hostname: result.hostname,
      port: result.port,
      resolvedIps: result.addresses.map((a) => a.address),
    });
  } catch (err) {
    if (err instanceof ValidationError) {
      return res.status(400).json({
        valid: false,
        error: err.code,
        message: err.message,
      });
    }
    return res.status(500).json({
      valid: false,
      error: 'INTERNAL_ERROR',
      message: 'Unexpected error while validating URL.',
    });
  }
});

const clientIndex = path.join(clientDist, 'index.html');
if (fs.existsSync(clientIndex)) {
  app.use(express.static(clientDist, { index: false, maxAge: config.nodeEnv === 'production' ? '1h' : 0 }));
  app.get('*', (req, res, next) => {
    if (req.path.startsWith('/api/')) return next();
    res.sendFile(clientIndex);
  });
}

// 404 handler
app.use((req, res) => {
  res.status(404).json({ error: 'NOT_FOUND', message: 'Endpoint not found.' });
});

// Error handler (including CORS rejection and malformed JSON)
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({
      error: 'INVALID_JSON',
      message: 'Request body must be valid JSON.',
    });
  }
  if (err && err.message && err.message.includes('CORS policy')) {
    return res.status(403).json({
      error: 'CORS_FORBIDDEN',
      message: err.message,
    });
  }
  return res.status(500).json({
    error: 'INTERNAL_ERROR',
    message: 'An unexpected server error occurred.',
  });
});

export function startServer(port = config.port) {
  return app.listen(port, () => {
    console.log(
      `[scanner-server] Listening on http://localhost:${port} (CORS: ${config.clientOrigins.join(', ')})`
    );
  });
}

// Start only when run directly (not when imported by tests)
const isDirectRun =
  Boolean(process.argv[1]) &&
  import.meta.url === pathToFileURL(process.argv[1]).href;
if (isDirectRun) {
  startServer();
}

export default app;
