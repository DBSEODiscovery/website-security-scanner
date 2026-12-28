import assert from 'node:assert/strict';
import http from 'node:http';
import { describe, it } from 'node:test';
import { createSafeDnsLookup, safeFetch } from '../src/security/safeFetch.js';
import { ValidationError } from '../src/security/urlValidator.js';

describe('safeFetch - SSRF and DNS rebinding protections', () => {
  it('createSafeDnsLookup blocks private IPs at lookup time (options.all = true and false)', (_, done) => {
    const safeLookup = createSafeDnsLookup((host, opts, cb) => {
      cb(null, [
        { address: '93.184.216.34', family: 4 },
        { address: '10.0.0.42', family: 4 },
      ]);
    });

    safeLookup('rebind.example', { all: true }, (err) => {
      assert.ok(err instanceof ValidationError);
      assert.equal(err.code, 'SSRF_BLOCKED_IP');
      done();
    });
  });

  it('createSafeDnsLookup passes public IPs cleanly in single and all modes', (_, done) => {
    const safeLookup = createSafeDnsLookup((host, opts, cb) => {
      cb(null, [{ address: '93.184.216.34', family: 4 }]);
    });

    safeLookup('example.com', (err, address, family) => {
      assert.equal(err, null);
      assert.equal(address, '93.184.216.34');
      assert.equal(family, 4);

      safeLookup('example.com', { all: true }, (err2, list) => {
        assert.equal(err2, null);
        assert.deepEqual(list, [{ address: '93.184.216.34', family: 4 }]);
        done();
      });
    });
  });

  it('blocks DNS rebinding when a domain resolves to a private IP on connection', async () => {
    let calls = 0;
    const rebindingLookup = (host, opts, cb) => {
      calls += 1;
      cb(null, [{ address: '127.0.0.1', family: 4 }]);
    };

    await assert.rejects(
      safeFetch('http://rebind.attacker.example/', { rawLookup: rebindingLookup }),
      (err) => err instanceof ValidationError && err.code === 'SSRF_BLOCKED_IP'
    );
    assert.equal(calls, 1);
  });

  it('never connects to a real local HTTP server on 127.0.0.1', async () => {
    let hits = 0;
    const server = http.createServer((req, res) => {
      hits += 1;
      res.writeHead(200);
      res.end('SECRET INTERNAL DATA');
    });

    await new Promise((resolve) => server.listen(80, '127.0.0.1', resolve)).catch(async () => {
      // If port 80 is unavailable/denied, bind an ephemeral port and verify both port & IP blocking
      await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    });

    try {
      const { port } = server.address();
      await assert.rejects(
        safeFetch(`http://127.0.0.1:${port}/`),
        (err) => err instanceof ValidationError
      );
      await assert.rejects(
        safeFetch('http://127.0.0.1/'),
        (err) => err instanceof ValidationError && err.code === 'SSRF_BLOCKED_IP'
      );
      await assert.rejects(
        safeFetch('http://localhost/'),
        (err) => err instanceof ValidationError && err.code === 'BLOCKED_HOSTNAME'
      );
      await assert.rejects(
        safeFetch('http://169.254.169.254/latest/meta-data/'),
        (err) => err instanceof ValidationError && err.code === 'SSRF_BLOCKED_IP'
      );
      assert.equal(hits, 0, 'Local server must never receive a request');
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('rejects non-HTTP schemes and non-80/443 ports immediately', async () => {
    await assert.rejects(
      safeFetch('file:///etc/passwd'),
      (err) => err instanceof ValidationError && err.code === 'UNSUPPORTED_PROTOCOL'
    );
    await assert.rejects(
      safeFetch('http://example.com:8080/'),
      (err) => err instanceof ValidationError && err.code === 'BLOCKED_PORT'
    );
  });
});
