import dns from 'node:dns/promises';
import net from 'node:net';
import { checkHostname, checkIp, stripHostDecorations } from './ipGuard.js';

export const ALLOWED_PROTOCOLS = new Set(['http:', 'https:']);
export const ALLOWED_PORTS = new Set(['', '80', '443']);
export const MAX_URL_LENGTH = 2048;

export class ValidationError extends Error {
  constructor(code, message, details = null) {
    super(message);
    this.name = 'ValidationError';
    this.code = code;
    this.details = details;
  }
}

/**
 * Normalize user input URL without hiding unsupported schemes.
 * - Bare domains like "example.com" become "https://example.com"
 * - Explicit schemes like "ftp://", "file://", "javascript:" are preserved so validation rejects them.
 */
export function normalizeInputUrl(rawInput) {
  if (typeof rawInput !== 'string') {
    throw new ValidationError('INVALID_URL', 'Please enter a valid URL string.');
  }

  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new ValidationError('INVALID_URL', 'URL cannot be empty.');
  }
  if (trimmed.length > MAX_URL_LENGTH) {
    throw new ValidationError('INVALID_URL', `URL is too long (max ${MAX_URL_LENGTH} characters).`);
  }
  if (/[\u0000-\u001f\u007f\s]/.test(trimmed)) {
    throw new ValidationError('INVALID_URL', 'URL must not contain spaces or control characters.');
  }

  // Already has "scheme://"
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    return trimmed;
  }

  // Protocol-relative URL like "//example.com"
  if (trimmed.startsWith('//')) {
    throw new ValidationError('INVALID_URL', 'Please include http:// or https:// in the URL.');
  }

  // Catch schemes without "//", e.g., "javascript:alert(1)", "data:text/html,...", "file:/etc/passwd"
  // Allow bare host:port like "example.com:8080/path" to be parsed and caught by port check.
  const schemeMatch = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$/);
  if (schemeMatch) {
    const afterColon = schemeMatch[2];
    const looksLikeHostPort = /^\d+(?:[/?#]|$)/.test(afterColon);
    if (!looksLikeHostPort) {
      return trimmed; // Preserve so protocol check rejects it with UNSUPPORTED_PROTOCOL
    }
  }

  return `https://${trimmed}`;
}

/**
 * Validate URL syntax, protocol, port, credentials, hostname, and literal IP safety.
 * Does NOT perform DNS lookup.
 */
export function validateUrlSyntax(rawInput, { allowDefaultScheme = true } = {}) {
  const candidate = allowDefaultScheme ? normalizeInputUrl(rawInput) : rawInput;

  if (typeof candidate !== 'string' || !candidate.trim()) {
    throw new ValidationError('INVALID_URL', 'URL cannot be empty.');
  }
  if (candidate.length > MAX_URL_LENGTH) {
    throw new ValidationError('INVALID_URL', `URL is too long (max ${MAX_URL_LENGTH} characters).`);
  }
  if (/[\u0000-\u001f\u007f\s]/.test(candidate)) {
    throw new ValidationError('INVALID_URL', 'URL must not contain spaces or control characters.');
  }

  // Reject backslashes inside the authority (before /, ?, or #) to prevent parser-differential tricks
  const schemeEnd = candidate.indexOf('://');
  if (schemeEnd === -1) {
    throw new ValidationError(
      'UNSUPPORTED_PROTOCOL',
      'Only http:// and https:// URLs are supported.'
    );
  }
  const restAfterScheme = candidate.slice(schemeEnd + 3);
  const authorityEndMatch = restAfterScheme.search(/[/?#]/);
  const authorityPart = authorityEndMatch === -1
    ? restAfterScheme
    : restAfterScheme.slice(0, authorityEndMatch);
  if (authorityPart.includes('\\')) {
    throw new ValidationError('INVALID_URL', 'Backslashes are not allowed in the URL host.');
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new ValidationError('INVALID_URL', 'Invalid URL format. Example: https://example.com');
  }

  if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
    throw new ValidationError(
      'UNSUPPORTED_PROTOCOL',
      `Protocol "${parsed.protocol}" is not allowed. Only http:// and https:// are supported.`
    );
  }

  if (parsed.username || parsed.password) {
    throw new ValidationError(
      'CREDENTIALS_NOT_ALLOWED',
      'URLs with embedded username or password are not allowed.'
    );
  }

  // Check raw explicit port as well, because WHATWG normalizes ":80" on http and ":443" on https to "".
  const portMatch = authorityPart.match(/(?:\]|[^:])+:(\d+)$/);
  if (portMatch && portMatch[1] !== '80' && portMatch[1] !== '443') {
    throw new ValidationError(
      'BLOCKED_PORT',
      `Port ${portMatch[1]} is not allowed. Only ports 80 and 443 are supported.`
    );
  }
  if (!ALLOWED_PORTS.has(parsed.port)) {
    throw new ValidationError(
      'BLOCKED_PORT',
      `Port ${parsed.port} is not allowed. Only ports 80 and 443 are supported.`
    );
  }

  const hostCheck = checkHostname(parsed.hostname);
  if (hostCheck.blocked) {
    const code = net.isIP(stripHostDecorations(parsed.hostname)) !== 0
      ? 'SSRF_BLOCKED_IP'
      : 'BLOCKED_HOSTNAME';
    throw new ValidationError(code, hostCheck.reason, { hostname: hostCheck.normalized });
  }

  const effectivePort = parsed.port
    ? Number.parseInt(parsed.port, 10)
    : parsed.protocol === 'https:'
      ? 443
      : 80;

  // Strip URL fragments since HTTP requests never send them.
  parsed.hash = '';

  return {
    url: parsed,
    href: parsed.href,
    protocol: parsed.protocol,
    hostname: hostCheck.normalized,
    rawHostname: parsed.hostname,
    port: effectivePort,
    isIpLiteral: Boolean(hostCheck.isIpLiteral),
  };
}

/**
 * Default DNS lookup returning all IPv4 and IPv6 addresses.
 */
async function defaultLookupAll(hostname) {
  return dns.lookup(hostname, { all: true, verbatim: true });
}

/**
 * Resolve DNS for a validated URL and ensure EVERY resolved IP is public/allowed.
 * Fails closed if DNS returns no records or any private/reserved/metadata IP.
 */
export async function validateUrlWithDns(rawInput, options = {}) {
  const {
    lookupAll = defaultLookupAll,
    allowDefaultScheme = true,
  } = options;

  const validated = validateUrlSyntax(rawInput, { allowDefaultScheme });

  if (validated.isIpLiteral) {
    const ipStatus = checkIp(validated.hostname);
    if (ipStatus.blocked) {
      throw new ValidationError('SSRF_BLOCKED_IP', ipStatus.reason, { ip: ipStatus.normalized });
    }
    return {
      ...validated,
      addresses: [{ address: ipStatus.normalized, family: ipStatus.version }],
    };
  }

  let records;
  try {
    records = await lookupAll(validated.hostname);
  } catch (err) {
    throw new ValidationError(
      'DNS_FAILED',
      `Could not resolve domain "${validated.hostname}".`,
      { code: err?.code || 'ENOTFOUND' }
    );
  }

  if (!Array.isArray(records) || records.length === 0) {
    throw new ValidationError(
      'DNS_FAILED',
      `Domain "${validated.hostname}" did not resolve to any IP address.`
    );
  }

  const safeAddresses = [];
  for (const record of records) {
    const ipStatus = checkIp(record.address);
    if (ipStatus.blocked) {
      throw new ValidationError(
        'SSRF_BLOCKED_IP',
        `Domain "${validated.hostname}" resolves to a blocked IP address (${ipStatus.normalized}: ${ipStatus.reason}).`,
        { hostname: validated.hostname, ip: ipStatus.normalized, reason: ipStatus.reason }
      );
    }
    safeAddresses.push({
      address: record.address,
      family: record.family || ipStatus.version,
    });
  }

  return {
    ...validated,
    addresses: safeAddresses,
  };
}
