import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { runScan } from '../src/scanner/runScan.js';
import { ValidationError } from '../src/security/urlValidator.js';

describe('runScan - full 9-step pipeline orchestration', () => {
  it('emits real progress events and builds a complete report for a fake suspicious fixture', async () => {
    const events = [];
    const fakeSuspiciousHtml = `
      <!doctype html>
      <html>
        <head><title>Demo Shop</title></head>
        <body>
          <h1>Demo Shop</h1>
          <iframe src="https://bad-frame.example/" width="0" height="0" style="display:none"></iframe>
          <script>eval(atob("YWxlcnQoMSk="));</script>
        </body>
      </html>
    `;

    const report = await runScan('https://demo.example/', {
      emit: (event, data) => events.push({ event, data }),
      validateFn: async () => ({
        href: 'https://demo.example/',
        hostname: 'demo.example',
        port: 443,
        addresses: [{ address: '93.184.216.34', family: 4 }],
      }),
      fetchFn: async (url) => {
        if (url === 'https://demo.example/') {
          return {
            url,
            status: 200,
            headers: { 'content-type': 'text/html' },
            body: fakeSuspiciousHtml,
            bodyBytes: Buffer.byteLength(fakeSuspiciousHtml),
            truncated: false,
            redirects: [],
            timingMs: 25,
          };
        }
        return { url, status: 404, headers: {}, body: '', bodyBytes: 0, truncated: false, redirects: [], timingMs: 10 };
      },
      inspectTlsFn: async () => ({
        checked: true,
        authorized: true,
        protocol: 'TLSv1.3',
        validTo: '2099-01-01T00:00:00.000Z',
        daysUntilExpiry: 120,
      }),
    });

    assert.ok(report);
    assert.equal(report.steps.length, 9);
    assert.ok(report.findings.some((f) => f.ruleId === 'hidden-iframe'));
    assert.ok(report.findings.some((f) => f.ruleId === 'obfuscated-js-eval-atob'));
    assert.ok(report.findings.some((f) => f.ruleId === 'missing-hsts'));

    const vtStep = report.steps.find((s) => s.stepId === 'virustotal');
    assert.equal(vtStep.status, 'could_not_check', 'virustotal stays could_not_check when no API key is configured');
    assert.equal(report.version, '1.0.0');
    assert.equal(report.target.virustotal.checked, false);

    // Non-WordPress demo page should accurately mark wp_detection & vulnerabilities done (not WP)
    assert.equal(report.steps.find((s) => s.stepId === 'wp_detection').status, 'done');
    assert.equal(report.steps.find((s) => s.stepId === 'vulnerabilities').status, 'done');

    assert.ok(events.some((e) => e.event === 'report'));
    assert.ok(report.summary.disclaimer.includes('100% safe'));
  });

  it('stops cleanly with scan_error when SSRF validation blocks a private IP', async () => {
    const events = [];
    const report = await runScan('http://127.0.0.1/', {
      emit: (event, data) => events.push({ event, data }),
      validateFn: async () => {
        throw new ValidationError('SSRF_BLOCKED_IP', 'Loopback address blocked.');
      },
    });
    assert.equal(report, null);
    assert.ok(events.some((e) => e.event === 'scan_error' && e.data.code === 'SSRF_BLOCKED_IP'));
  });

  it('still reports expired TLS certificate even if main fetch fails verification', async () => {
    const report = await runScan('https://expired.example/', {
      validateFn: async () => ({
        href: 'https://expired.example/',
        hostname: 'expired.example',
        port: 443,
        addresses: [{ address: '93.184.216.34', family: 4 }],
      }),
      fetchFn: async () => {
        const err = new Error('certificate has expired');
        err.details = { code: 'CERT_HAS_EXPIRED' };
        throw err;
      },
      inspectTlsFn: async () => ({
        checked: true,
        authorized: false,
        authorizationError: 'CERT_HAS_EXPIRED',
        validTo: '2024-01-01T00:00:00.000Z',
        daysUntilExpiry: -100,
      }),
    });

    assert.ok(report);
    assert.equal(report.steps.find((s) => s.stepId === 'fetch_site').status, 'could_not_check');
    assert.equal(report.steps.find((s) => s.stepId === 'ssl_headers').status, 'issue');
    assert.ok(report.findings.some((f) => f.ruleId === 'ssl-expired'));
  });

  it('records VirusTotal findings from the injected checker without calling the real API', async () => {
    const report = await runScan('https://vt.example/', {
      validateFn: async () => ({
        href: 'https://vt.example/',
        hostname: 'vt.example',
        port: 443,
        addresses: [{ address: '93.184.216.34', family: 4 }],
      }),
      fetchFn: async (url) => ({
        url,
        status: 200,
        headers: {
          'content-type': 'text/html',
          'strict-transport-security': 'max-age=31536000',
          'content-security-policy': "default-src 'self'",
          'x-content-type-options': 'nosniff',
          'x-frame-options': 'DENY',
          'referrer-policy': 'no-referrer',
        },
        body: '<html><body><h1>Clean</h1></body></html>',
        bodyBytes: 42,
        truncated: false,
        redirects: [],
        timingMs: 12,
      }),
      inspectTlsFn: async () => ({
        checked: true,
        authorized: true,
        protocol: 'TLSv1.3',
        validTo: '2099-01-01T00:00:00.000Z',
        daysUntilExpiry: 120,
      }),
      checkVtFn: async () => ({
        checked: true,
        fromCache: false,
        guiUrl: 'https://www.virustotal.com/gui/url/abc',
        stats: { malicious: 2, suspicious: 0, harmless: 70, undetected: 10, totalEngines: 82 },
        findings: [
          {
            id: 'virustotal-malicious-test',
            ruleId: 'virustotal-malicious',
            title: 'VirusTotal flagged URL',
            severity: 'High',
            confidence: 'Confirmed',
            category: 'Reputation',
            evidence: { url: '', snippet: '', detail: '' },
            risk: 'Flagged',
            fix: { where: 'Hosting', exactFileKnown: false, steps: [], verify: '' },
          },
        ],
        couldNotCheck: [],
      }),
    });

    assert.ok(report);
    assert.equal(report.steps.find((s) => s.stepId === 'virustotal').status, 'issue');
    assert.equal(report.target.virustotal.checked, true);
    assert.ok(report.findings.some((f) => f.ruleId === 'virustotal-malicious'));
  });

  it('finds a WordPress install on /blog when the homepage is a normal site', async () => {
    const report = await runScan('https://shop.example/', {
      validateFn: async () => ({
        href: 'https://shop.example/',
        hostname: 'shop.example',
        port: 443,
        addresses: [{ address: '93.184.216.34', family: 4 }],
      }),
      fetchFn: async (url) => {
        if (url === 'https://shop.example/' || url === 'https://shop.example') {
          return {
            url: 'https://shop.example/',
            status: 200,
            headers: { 'content-type': 'text/html' },
            body: '<html><body><a href="/blog">Blog</a><h1>Shop</h1></body></html>',
            bodyBytes: 70,
            truncated: false,
            redirects: [],
            timingMs: 10,
          };
        }
        if (String(url).includes('/blog')) {
          return {
            url: 'https://shop.example/blog/',
            status: 200,
            headers: { 'content-type': 'text/html', link: '<https://shop.example/blog/wp-json/>; rel="https://api.w.org/"' },
            body: '<html><head><link rel="https://api.w.org/" href="https://shop.example/blog/wp-json/" /></head><body><link href="/blog/wp-content/themes/kriti/style.css" /></body></html>',
            bodyBytes: 180,
            truncated: false,
            redirects: [],
            timingMs: 10,
          };
        }
        return { url, status: 404, headers: {}, body: '', bodyBytes: 0, truncated: false, redirects: [], timingMs: 8 };
      },
      inspectTlsFn: async () => ({
        checked: true,
        authorized: true,
        protocol: 'TLSv1.3',
        validTo: '2099-01-01T00:00:00.000Z',
        daysUntilExpiry: 90,
      }),
      checkVtFn: async () => ({
        checked: false,
        findings: [],
        couldNotCheck: ['skipped in test'],
      }),
    });

    assert.equal(report.target.wordpress.isWordPress, true);
    assert.equal(report.target.wordpress.homepageWasWordPress, false);
    assert.match(report.target.wordpress.detectedOn, /\/blog\/?$/);
    assert.equal(report.steps.find((s) => s.stepId === 'wp_detection').status, 'done');
  });

  it('reports casino spam injected into a WordPress blog post discovered from the homepage', async () => {
    const infectedUrl = 'https://shop.example/blog/soya-chunks/';
    const report = await runScan('https://shop.example/', {
      validateFn: async () => ({
        href: 'https://shop.example/',
        hostname: 'shop.example',
        port: 443,
        addresses: [{ address: '93.184.216.34', family: 4 }],
      }),
      fetchFn: async (url) => {
        const href = String(url);
        if (href === 'https://shop.example/' || href === 'https://shop.example') {
          return {
            url: 'https://shop.example/',
            status: 200,
            headers: { 'content-type': 'text/html' },
            body: '<html><body><a href="/blog">Blog</a><h1>Shop</h1></body></html>',
            bodyBytes: 70,
            truncated: false,
            redirects: [],
            timingMs: 10,
          };
        }
        if (href.includes('/feed')) {
          return {
            url: 'https://shop.example/blog/feed/',
            status: 200,
            headers: { 'content-type': 'application/rss+xml' },
            body: `<?xml version="1.0"?><rss><channel><item><title>Soya Chunks</title><link>${infectedUrl}</link><description>When choosing an online casino for online gambling, users should check quality.</description></item></channel></rss>`,
            bodyBytes: 240,
            truncated: false,
            redirects: [],
            timingMs: 10,
          };
        }
        if (href.includes('/soya-chunks')) {
          return {
            url: infectedUrl,
            status: 200,
            headers: { 'content-type': 'text/html' },
            body: '<html><head><title>Soya Chunks</title></head><body><p>When choosing an online casino for online gambling, users should check quality.</p></body></html>',
            bodyBytes: 180,
            truncated: false,
            redirects: [],
            timingMs: 10,
          };
        }
        if (href.includes('/blog')) {
          return {
            url: 'https://shop.example/blog/',
            status: 200,
            headers: { 'content-type': 'text/html', link: '<https://shop.example/blog/wp-json/>; rel="https://api.w.org/"' },
            body: '<html><head><link rel="https://api.w.org/" href="https://shop.example/blog/wp-json/" /></head><body><h1>Company blog</h1></body></html>',
            bodyBytes: 180,
            truncated: false,
            redirects: [],
            timingMs: 10,
          };
        }
        return { url: href, status: 404, headers: {}, body: '', bodyBytes: 0, truncated: false, redirects: [], timingMs: 8 };
      },
      inspectTlsFn: async () => ({
        checked: true,
        authorized: true,
        protocol: 'TLSv1.3',
        validTo: '2099-01-01T00:00:00.000Z',
        daysUntilExpiry: 90,
      }),
      checkVtFn: async () => ({
        checked: false,
        findings: [],
        couldNotCheck: ['skipped in test'],
      }),
    });

    assert.equal(report.target.wordpress.isWordPress, true);
    assert.ok(report.findings.some((finding) => finding.ruleId === 'wordpress-feed-spam'));
    assert.ok(report.findings.some((finding) => finding.ruleId === 'visible-spam-injection'));
  });
});
