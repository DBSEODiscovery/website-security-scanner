import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { TtlCache } from '../src/scanner/cache.js';
import {
  buildVirusTotalResult,
  checkVirusTotal,
  VirusTotalRateQueue,
} from '../src/scanner/virusTotal.js';

function jsonResponse(status, body, headers = {}) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get(name) {
        return headers[String(name).toLowerCase()] || null;
      },
    },
    json: async () => body,
  };
}

describe('virusTotal - result mapping, cache, and error handling', () => {
  it('maps malicious engine stats into a High/Critical reputation finding', () => {
    const result = buildVirusTotalResult({
      targetUrl: 'https://example.com/',
      analysisId: 'u-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-1',
      attributes: {
        date: 1_700_000_000,
        stats: { malicious: 3, suspicious: 1, harmless: 60, undetected: 10 },
        results: {
          EngineA: { category: 'malicious', result: 'malware', engine_name: 'EngineA' },
        },
      },
    });

    assert.equal(result.checked, true);
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].ruleId, 'virustotal-malicious');
    assert.equal(result.findings[0].severity, 'Critical');
    assert.match(result.guiUrl, /virustotal\.com\/gui\/url\/aaaaaaaa/);
  });

  it('maps suspicious-only stats into a Medium finding', () => {
    const result = buildVirusTotalResult({
      targetUrl: 'https://example.com/',
      analysisId: 'u-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-1',
      attributes: {
        stats: { malicious: 0, suspicious: 2, harmless: 50, undetected: 20 },
        results: {
          EngineB: { category: 'suspicious', result: 'suspicious', engine_name: 'EngineB' },
        },
      },
    });

    assert.equal(result.findings[0].ruleId, 'virustotal-suspicious');
    assert.equal(result.findings[0].severity, 'Medium');
  });

  it('returns couldNotCheck when the API key is missing', async () => {
    const result = await checkVirusTotal('https://example.com/', { apiKey: '' });
    assert.equal(result.checked, false);
    assert.match(result.couldNotCheck[0], /VT_API_KEY/);
  });

  it('returns a cached result without calling the network', async () => {
    const cache = new TtlCache({ ttlMs: 60_000 });
    cache.set('https://cached.example/', {
      checked: true,
      fromCache: false,
      findings: [],
      stats: { malicious: 0, suspicious: 0, harmless: 1, undetected: 1, totalEngines: 2 },
      couldNotCheck: [],
    });

    let calls = 0;
    const result = await checkVirusTotal('https://cached.example/', {
      apiKey: 'test-key',
      cache,
      fetchImpl: async () => {
        calls += 1;
        throw new Error('network should not be used');
      },
    });

    assert.equal(calls, 0);
    assert.equal(result.fromCache, true);
    assert.equal(result.checked, true);
  });

  it('handles HTTP 429 without throwing out of the scan helper', async () => {
    const queue = new VirusTotalRateQueue({
      maxPerMinute: 10,
      maxPerDay: 50,
      sleepFn: async () => {},
    });
    const result = await checkVirusTotal('https://limited.example/', {
      apiKey: 'test-key',
      cache: new TtlCache({ ttlMs: 60_000 }),
      queue,
      fetchImpl: async () => jsonResponse(429, {}, { 'retry-after': '12' }),
    });

    assert.equal(result.checked, false);
    assert.equal(result.errorCode, 'VT_RATE_LIMITED');
    assert.match(result.couldNotCheck[0], /429/);
  });

  it('submits, polls until completed, and caches the clean result', async () => {
    const cache = new TtlCache({ ttlMs: 60_000 });
    const queue = new VirusTotalRateQueue({
      maxPerMinute: 10,
      maxPerDay: 50,
      sleepFn: async () => {},
    });
    const analysisId = 'u-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc-99';
    let calls = 0;

    const fetchImpl = async (url) => {
      calls += 1;
      if (String(url).endsWith('/urls')) {
        return jsonResponse(200, { data: { id: analysisId } });
      }
      return jsonResponse(200, {
        data: {
          attributes: {
            status: 'completed',
            date: 1_700_000_000,
            stats: { malicious: 0, suspicious: 0, harmless: 70, undetected: 8 },
            results: {},
          },
        },
      });
    };

    const first = await checkVirusTotal('https://clean.example/', {
      apiKey: 'test-key',
      cache,
      queue,
      fetchImpl,
      sleepImpl: async () => {},
      initialPollDelayMs: 0,
      pollDelaysMs: [],
    });

    assert.equal(first.checked, true);
    assert.equal(first.findings.length, 0);
    assert.equal(first.fromCache, false);
    assert.equal(calls, 2);

    const second = await checkVirusTotal('https://clean.example/', {
      apiKey: 'test-key',
      cache,
      queue,
      fetchImpl,
    });
    assert.equal(second.fromCache, true);
    assert.equal(calls, 2);
  });

  it('stops politely when the scan is aborted before polling finishes', async () => {
    const queue = new VirusTotalRateQueue({
      maxPerMinute: 10,
      maxPerDay: 50,
      sleepFn: async () => {},
    });
    const result = await checkVirusTotal('https://abort.example/', {
      apiKey: 'test-key',
      cache: new TtlCache({ ttlMs: 60_000 }),
      queue,
      isAborted: () => true,
      fetchImpl: async () => jsonResponse(200, { data: { id: 'u-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd-1' } }),
      sleepImpl: async () => {},
      initialPollDelayMs: 0,
      pollDelaysMs: [0],
    });

    assert.equal(result.checked, false);
    assert.match(result.couldNotCheck[0], /cancelled/i);
  });
});
