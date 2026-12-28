import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzeSslAndHeaders } from '../src/scanner/sslAndHeaders.js';

const STRONG_HEADERS = {
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  server: 'cloudflare',
};

describe('sslAndHeaders - HTTPS, TLS cert, and header checks', () => {
  it('returns zero findings for clean HTTPS site with valid cert and strong headers', () => {
    const result = analyzeSslAndHeaders({
      initialUrl: 'https://example.com/',
      finalUrl: 'https://example.com/',
      headers: STRONG_HEADERS,
      tlsInfo: {
        checked: true,
        authorized: true,
        authorizationError: null,
        protocol: 'TLSv1.3',
        subjectCN: 'example.com',
        issuerCN: 'Let\'s Encrypt',
        validTo: '2099-01-01T00:00:00.000Z',
        daysUntilExpiry: 90,
      },
    });
    assert.equal(result.findings.length, 0);
    assert.equal(result.couldNotCheck.length, 0);
  });

  it('flags HTTP-only site and missing security headers', () => {
    const result = analyzeSslAndHeaders({
      initialUrl: 'http://example.com/',
      finalUrl: 'http://example.com/',
      headers: {
        server: 'Apache/2.4.52',
        'x-powered-by': 'PHP/8.1.2',
      },
      tlsInfo: null,
    });
    const ruleIds = new Set(result.findings.map((f) => f.ruleId));
    assert.ok(ruleIds.has('no-https'));
    assert.ok(ruleIds.has('missing-csp'));
    assert.ok(ruleIds.has('missing-xfo'));
    assert.ok(ruleIds.has('missing-xcto'));
    assert.ok(ruleIds.has('missing-referrer-policy'));
    assert.ok(ruleIds.has('missing-permissions-policy'));
    assert.ok(ruleIds.has('server-version-leak'));
    assert.ok(!ruleIds.has('missing-hsts'), 'HSTS check applies to HTTPS only');
  });

  it('flags expired TLS certificate as Critical', () => {
    const result = analyzeSslAndHeaders({
      initialUrl: 'https://expired.example/',
      finalUrl: 'https://expired.example/',
      headers: STRONG_HEADERS,
      tlsInfo: {
        checked: true,
        authorized: false,
        authorizationError: 'CERT_HAS_EXPIRED',
        validTo: '2024-01-01T00:00:00.000Z',
        daysUntilExpiry: -50,
        issuerCN: 'Test CA',
      },
    });
    const finding = result.findings.find((f) => f.ruleId === 'ssl-expired');
    assert.ok(finding);
    assert.equal(finding.severity, 'Critical');
    assert.equal(finding.confidence, 'Confirmed');
    assert.ok(finding.fix.steps.length > 0);
  });

  it('flags cert expiring within 14 days as Medium and TLSv1.1 as Medium', () => {
    const result = analyzeSslAndHeaders({
      initialUrl: 'https://soon.example/',
      finalUrl: 'https://soon.example/',
      headers: { ...STRONG_HEADERS, 'strict-transport-security': 'max-age=3600' },
      tlsInfo: {
        checked: true,
        authorized: true,
        protocol: 'TLSv1.1',
        validTo: '2027-01-05T00:00:00.000Z',
        daysUntilExpiry: 7,
      },
    });
    const ruleIds = new Set(result.findings.map((f) => f.ruleId));
    assert.ok(ruleIds.has('ssl-expiring-soon'));
    assert.ok(ruleIds.has('tls-legacy-protocol'));
    assert.ok(ruleIds.has('weak-hsts'));
  });

  it('records couldNotCheck when TLS handshake fails', () => {
    const result = analyzeSslAndHeaders({
      initialUrl: 'https://example.com/',
      finalUrl: 'https://example.com/',
      headers: STRONG_HEADERS,
      tlsInfo: { checked: false, reason: 'TLS handshake timed out.' },
    });
    assert.equal(result.couldNotCheck.length, 1);
    assert.match(result.couldNotCheck[0], /timed out/i);
  });
});
