import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import zlib from 'node:zlib';
import { checkIp } from './ipGuard.js';
import { validateUrlSyntax, ValidationError } from './urlValidator.js';

const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);

export class SafeFetchError extends Error {
  constructor(code, message, details = null) {
    super(message);
    this.name = 'SafeFetchError';
    this.code = code;
    this.details = details;
  }
}

/**
 * Create a Node.js DNS lookup function that resolves at connection time
 * and rejects ANY private, loopback, link-local, metadata, or reserved IP.
 * Protects against DNS rebinding (TOCTOU) attacks.
 */
export function createSafeDnsLookup(rawLookup = dns.lookup) {
  return function safeLookup(hostname, options, callback) {
    // Support Node's optional options argument: lookup(host, cb) or lookup(host, opts, cb)
    const cb = typeof options === 'function' ? options : callback;
    const opts = typeof options === 'object' && options !== null ? options : {};

    rawLookup(hostname, { ...opts, all: true, verbatim: true }, (err, addresses) => {
      if (err) {
        return cb(
          new ValidationError('DNS_FAILED', `Could not resolve domain "${hostname}".`, {
            code: err.code || 'DNS_ERROR',
          })
        );
      }

      if (!Array.isArray(addresses) || addresses.length === 0) {
        return cb(
          new ValidationError('DNS_FAILED', `Domain "${hostname}" returned no IP addresses.`)
        );
      }

      const validated = [];
      for (const entry of addresses) {
        const ipCheck = checkIp(entry.address);
        if (ipCheck.blocked) {
          return cb(
            new ValidationError(
              'SSRF_BLOCKED_IP',
              `Blocked connection to "${hostname}" (${ipCheck.normalized}: ${ipCheck.reason}).`,
              { hostname, ip: ipCheck.normalized, reason: ipCheck.reason }
            )
          );
        }
        validated.push({
          address: entry.address,
          family: entry.family || ipCheck.version,
        });
      }

      if (opts.all) {
        return cb(null, validated);
      }
      return cb(null, validated[0].address, validated[0].family);
    });
  };
}

function createDecompressor(contentEncoding) {
  const enc = (contentEncoding || '').toLowerCase().trim();
  if (enc === 'gzip' || enc === 'x-gzip') {
    return zlib.createGunzip();
  }
  if (enc === 'deflate') {
    return zlib.createInflate();
  }
  if (enc === 'br') {
    return zlib.createBrotliDecompress();
  }
  return null;
}

function extractCertificateInfo(socket) {
  if (!socket || typeof socket.getPeerCertificate !== 'function') {
    return null;
  }
  const cert = socket.getPeerCertificate(false);
  if (!cert || Object.keys(cert).length === 0) {
    return null;
  }
  return {
    subject: cert.subject || null,
    issuer: cert.issuer || null,
    validFrom: cert.valid_from || null,
    validTo: cert.valid_to || null,
    serialNumber: cert.serialNumber || null,
    subjectAltName: cert.subjectaltname || null,
    authorized: Boolean(socket.authorized),
    authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
  };
}

/**
 * Perform a single SSRF-protected GET request (no automatic redirects).
 */
function performSingleRequest(target, options) {
  const {
    timeoutMs,
    maxBytes,
    truncateOnLimit,
    headers,
    lookupFn,
    rejectUnauthorized,
  } = options;

  const isHttps = target.protocol === 'https:';
  const transport = isHttps ? https : http;

  return new Promise((resolve, reject) => {
    let settled = false;
    let totalRawBytes = 0;
    let totalDecodedBytes = 0;
    let truncated = false;
    let remoteAddress = null;
    let certificate = null;

    const doneResolve = (val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(val);
    };

    const doneReject = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    };

    const req = transport.request(
      {
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port,
        path: `${target.url.pathname}${target.url.search}`,
        method: 'GET',
        agent: false, // Never reuse sockets across hosts or stale DNS lookups
        lookup: lookupFn,
        rejectUnauthorized,
        headers: {
          'Accept-Encoding': 'gzip, deflate, br',
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          ...headers,
        },
      },
      (res) => {
        const socket = res.socket;
        if (socket) {
          remoteAddress = socket.remoteAddress || remoteAddress;
          if (remoteAddress && checkIp(remoteAddress).blocked) {
            req.destroy();
            return doneReject(
              new ValidationError(
                'SSRF_BLOCKED_IP',
                `Blocked connection to resolved IP ${remoteAddress}.`,
                { ip: remoteAddress }
              )
            );
          }
          if (isHttps) {
            certificate = extractCertificateInfo(socket);
          }
        }

        // For redirects, don't bother buffering the body — return metadata immediately.
        const status = res.statusCode || 0;
        if (REDIRECT_STATUS_CODES.has(status) && res.headers.location) {
          res.resume();
          return doneResolve({
            url: target.href,
            status,
            headers: res.headers,
            body: '',
            bodyBytes: 0,
            truncated: false,
            remoteAddress,
            certificate,
          });
        }

        // Guard against obviously oversized Content-Length before reading
        const contentLengthHeader = res.headers['content-length'];
        if (!truncateOnLimit && contentLengthHeader) {
          const declared = Number.parseInt(contentLengthHeader, 10);
          if (Number.isFinite(declared) && declared > maxBytes) {
            res.destroy();
            req.destroy();
            return doneReject(
              new SafeFetchError(
                'RESPONSE_TOO_LARGE',
                `Response exceeds the maximum allowed size (${maxBytes} bytes).`,
                { contentLength: declared, maxBytes }
              )
            );
          }
        }

        const chunks = [];
        const decompressor = createDecompressor(res.headers['content-encoding']);
        const stream = decompressor ? res.pipe(decompressor) : res;

        const finishBody = () => {
          const buf = Buffer.concat(chunks);
          doneResolve({
            url: target.href,
            status,
            headers: res.headers,
            body: buf.toString('utf8'),
            bodyBytes: buf.length,
            truncated,
            remoteAddress,
            certificate,
          });
        };

        res.on('data', (chunk) => {
          totalRawBytes += chunk.length;
          // Safety valve against huge raw payloads (including zero-output padded gzip streams)
          const rawLimit = decompressor ? maxBytes * 5 : maxBytes * 3;
          if (totalRawBytes > rawLimit) {
            if (truncateOnLimit) {
              truncated = true;
              if (decompressor) decompressor.destroy();
              res.destroy();
            } else {
              if (decompressor) decompressor.destroy();
              res.destroy();
              req.destroy();
              doneReject(
                new SafeFetchError(
                  'RESPONSE_TOO_LARGE',
                  `Response exceeds the maximum allowed size (${maxBytes} bytes).`
                )
              );
            }
          }
        });

        stream.on('data', (chunk) => {
          if (settled) return;
          const remaining = maxBytes - totalDecodedBytes;
          if (chunk.length > remaining) {
            if (truncateOnLimit) {
              if (remaining > 0) {
                chunks.push(chunk.subarray(0, remaining));
                totalDecodedBytes += remaining;
              }
              truncated = true;
              stream.destroy();
              res.destroy();
              req.destroy();
              return finishBody();
            }
            stream.destroy();
            res.destroy();
            req.destroy();
            return doneReject(
              new SafeFetchError(
                'RESPONSE_TOO_LARGE',
                `Response exceeds the maximum allowed size (${maxBytes} bytes).`,
                { maxBytes }
              )
            );
          }
          chunks.push(chunk);
          totalDecodedBytes += chunk.length;
        });

        stream.on('end', () => {
          finishBody();
        });

        stream.on('error', (err) => {
          if (truncateOnLimit && truncated) {
            return finishBody();
          }
          doneReject(
            new SafeFetchError('DECODE_ERROR', `Failed to read response body: ${err.message}`)
          );
        });

        if (decompressor) {
          res.on('error', (err) => {
            decompressor.destroy(err);
          });
        }
      }
    );

    // Defense-in-depth: inspect resolved IP right when socket connects.
    req.on('socket', (socket) => {
      socket.on('connect', () => {
        if (socket.remoteAddress && checkIp(socket.remoteAddress).blocked) {
          req.destroy(
            new ValidationError(
              'SSRF_BLOCKED_IP',
              `Blocked connection to resolved IP ${socket.remoteAddress}.`,
              { ip: socket.remoteAddress }
            )
          );
        }
      });
    });

    const timer = setTimeout(() => {
      req.destroy(
        new SafeFetchError('TIMEOUT', `Request timed out after ${timeoutMs} ms.`)
      );
    }, timeoutMs);

    req.on('error', (err) => {
      if (err instanceof ValidationError || err instanceof SafeFetchError) {
        return doneReject(err);
      }
      if (err.code === 'ECONNRESET' || err.code === 'ECONNREFUSED') {
        return doneReject(
          new SafeFetchError('CONNECTION_FAILED', `Connection failed (${err.code}).`, {
            code: err.code,
          })
        );
      }
      return doneReject(
        new SafeFetchError('NETWORK_ERROR', `Network error: ${err.message}`, {
          code: err.code || null,
        })
      );
    });

    req.end();
  });
}

/**
 * Fetch a URL safely with:
 * - Strict URL & port validation (http/https on 80/443 only)
 * - Connection-time DNS lookup & IP blocking (IPv4 + IPv6, anti-DNS-rebinding)
 * - Manual redirect following with full re-validation on every hop
 * - Per-request timeout and response byte limit (including after decompression)
 */
export async function safeFetch(rawUrl, options = {}) {
  const {
    timeoutMs = 10_000,
    maxBytes = 2 * 1024 * 1024,
    maxRedirects = 5,
    truncateOnLimit = false,
    headers = {},
    rawLookup = dns.lookup,
    rejectUnauthorized = true,
  } = options;

  const lookupFn = createSafeDnsLookup(rawLookup);
  const startTime = Date.now();
  const redirects = [];

  let currentUrl = rawUrl;
  let initialHref = null;

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const target = validateUrlSyntax(currentUrl, { allowDefaultScheme: hop === 0 });
    if (hop === 0) {
      initialHref = target.href;
    }

    const res = await performSingleRequest(target, {
      timeoutMs,
      maxBytes,
      truncateOnLimit,
      headers,
      lookupFn,
      rejectUnauthorized,
    });

    const location = res.headers?.location;
    if (REDIRECT_STATUS_CODES.has(res.status) && location) {
      if (hop >= maxRedirects) {
        throw new SafeFetchError(
          'TOO_MANY_REDIRECTS',
          `Stopped after ${maxRedirects} redirects.`,
          { redirects }
        );
      }

      let nextUrl;
      try {
        nextUrl = new URL(location, target.href).href;
      } catch {
        throw new SafeFetchError(
          'INVALID_REDIRECT',
          `Server returned an invalid redirect location: "${location}".`
        );
      }

      // Immediately validate the redirect target before issuing the next hop
      validateUrlSyntax(nextUrl, { allowDefaultScheme: false });

      redirects.push({
        from: target.href,
        status: res.status,
        to: nextUrl,
      });
      currentUrl = nextUrl;
      continue;
    }

    return {
      ...res,
      initialUrl: initialHref,
      redirects,
      timingMs: Date.now() - startTime,
    };
  }

  throw new SafeFetchError('TOO_MANY_REDIRECTS', `Stopped after ${maxRedirects} redirects.`);
}
