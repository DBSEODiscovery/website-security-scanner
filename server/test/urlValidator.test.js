import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  validateUrlSyntax,
  validateUrlWithDns,
  ValidationError,
} from '../src/security/urlValidator.js';

function assertThrowsCode(fn, expectedCode) {
  assert.throws(fn, (err) => {
    assert.ok(err instanceof ValidationError, `Expected ValidationError, got ${err}`);
    assert.equal(err.code, expectedCode, `Expected code ${expectedCode}, got ${err.code}: ${err.message}`);
    return true;
  });
}

describe('urlValidator - syntax, protocol, port, and obfuscation checks', () => {
  it('accepts valid http and https URLs on default and explicit 80/443 ports', () => {
    assert.equal(validateUrlSyntax('https://example.com').href, 'https://example.com/');
    assert.equal(validateUrlSyntax('http://example.com/path?a=1').href, 'http://example.com/path?a=1');
    assert.equal(validateUrlSyntax('http://example.com:80/').port, 80);
    assert.equal(validateUrlSyntax('https://example.com:443/').port, 443);
    assert.equal(validateUrlSyntax('http://example.com:443/').port, 443);
    assert.equal(validateUrlSyntax('https://example.com:80/').port, 80);
    assert.equal(validateUrlSyntax('example.com').href, 'https://example.com/');
  });

  it('strips URL fragments', () => {
    assert.equal(validateUrlSyntax('https://example.com/page#secret').href, 'https://example.com/page');
  });

  it('allows public IPv4 and IPv6 literals', () => {
    const v4 = validateUrlSyntax('http://93.184.216.34/');
    assert.equal(v4.isIpLiteral, true);
    assert.equal(v4.hostname, '93.184.216.34');

    const v6 = validateUrlSyntax('https://[2606:2800:220:1:248:1893:25c8:1946]/');
    assert.equal(v6.isIpLiteral, true);
  });

  it('rejects empty, invalid, oversized, and whitespace-containing URLs', () => {
    assertThrowsCode(() => validateUrlSyntax(''), 'INVALID_URL');
    assertThrowsCode(() => validateUrlSyntax('   '), 'INVALID_URL');
    assertThrowsCode(() => validateUrlSyntax(null), 'INVALID_URL');
    assertThrowsCode(() => validateUrlSyntax('//example.com'), 'INVALID_URL');
    assertThrowsCode(() => validateUrlSyntax('https://example.com/bad path'), 'INVALID_URL');
    assertThrowsCode(() => validateUrlSyntax(`https://example.com/${'a'.repeat(2100)}`), 'INVALID_URL');
    assertThrowsCode(() => validateUrlSyntax('http://evil.com\\@127.0.0.1/'), 'INVALID_URL');
  });

  it('rejects unsupported protocols', () => {
    assertThrowsCode(() => validateUrlSyntax('ftp://example.com'), 'UNSUPPORTED_PROTOCOL');
    assertThrowsCode(() => validateUrlSyntax('file:///etc/passwd'), 'UNSUPPORTED_PROTOCOL');
    assertThrowsCode(() => validateUrlSyntax('javascript:alert(1)'), 'UNSUPPORTED_PROTOCOL');
    assertThrowsCode(() => validateUrlSyntax('data:text/html,<h1>hi</h1>'), 'UNSUPPORTED_PROTOCOL');
    assertThrowsCode(() => validateUrlSyntax('gopher://127.0.0.1:6379/'), 'UNSUPPORTED_PROTOCOL');
  });

  it('rejects embedded credentials', () => {
    assertThrowsCode(() => validateUrlSyntax('https://admin:pass@example.com/'), 'CREDENTIALS_NOT_ALLOWED');
    assertThrowsCode(() => validateUrlSyntax('http://user@example.com/'), 'CREDENTIALS_NOT_ALLOWED');
  });

  it('rejects disallowed ports', () => {
    assertThrowsCode(() => validateUrlSyntax('http://example.com:8080/'), 'BLOCKED_PORT');
    assertThrowsCode(() => validateUrlSyntax('https://example.com:8443/'), 'BLOCKED_PORT');
    assertThrowsCode(() => validateUrlSyntax('http://example.com:22/'), 'BLOCKED_PORT');
    assertThrowsCode(() => validateUrlSyntax('http://example.com:6379/'), 'BLOCKED_PORT');
    assertThrowsCode(() => validateUrlSyntax('example.com:3000'), 'BLOCKED_PORT');
  });

  it('blocks localhost, internal hostnames, and obfuscated private IPs', () => {
    assertThrowsCode(() => validateUrlSyntax('http://localhost/'), 'BLOCKED_HOSTNAME');
    assertThrowsCode(() => validateUrlSyntax('http://localhost:80/'), 'BLOCKED_HOSTNAME');
    assertThrowsCode(() => validateUrlSyntax('http://sub.localhost/'), 'BLOCKED_HOSTNAME');
    assertThrowsCode(() => validateUrlSyntax('http://metadata.google.internal/'), 'BLOCKED_HOSTNAME');
    assertThrowsCode(() => validateUrlSyntax('http://redis/'), 'BLOCKED_HOSTNAME');

    assertThrowsCode(() => validateUrlSyntax('http://127.0.0.1/'), 'SSRF_BLOCKED_IP');
    assertThrowsCode(() => validateUrlSyntax('http://169.254.169.254/latest/meta-data/'), 'SSRF_BLOCKED_IP');
    assertThrowsCode(() => validateUrlSyntax('http://10.0.0.5/'), 'SSRF_BLOCKED_IP');
    assertThrowsCode(() => validateUrlSyntax('http://192.168.1.1/'), 'SSRF_BLOCKED_IP');
    assertThrowsCode(() => validateUrlSyntax('http://[::1]/'), 'SSRF_BLOCKED_IP');
    assertThrowsCode(() => validateUrlSyntax('http://[::ffff:127.0.0.1]/'), 'SSRF_BLOCKED_IP');
    assertThrowsCode(() => validateUrlSyntax('http://[fd00:ec2::254]/'), 'SSRF_BLOCKED_IP');

    // WHATWG URL normalizes decimal, hex, and octal IPv4 forms to 127.0.0.1
    assertThrowsCode(() => validateUrlSyntax('http://2130706433/'), 'SSRF_BLOCKED_IP');
    assertThrowsCode(() => validateUrlSyntax('http://0x7f000001/'), 'SSRF_BLOCKED_IP');
    assertThrowsCode(() => validateUrlSyntax('http://0177.0.0.1/'), 'SSRF_BLOCKED_IP');
  });
});

describe('urlValidator - DNS resolution SSRF checks', () => {
  it('allows domain when all resolved IPs are public', async () => {
    const result = await validateUrlWithDns('https://example.com', {
      lookupAll: async () => [
        { address: '93.184.216.34', family: 4 },
        { address: '2606:2800:220:1:248:1893:25c8:1946', family: 6 },
      ],
    });
    assert.equal(result.addresses.length, 2);
  });

  it('blocks domain if ANY resolved IP is private or metadata', async () => {
    await assert.rejects(
      validateUrlWithDns('https://dual.attacker.example', {
        lookupAll: async () => [
          { address: '93.184.216.34', family: 4 },
          { address: '169.254.169.254', family: 4 },
        ],
      }),
      (err) => err instanceof ValidationError && err.code === 'SSRF_BLOCKED_IP'
    );
  });

  it('blocks domain when DNS returns IPv4-mapped IPv6 loopback', async () => {
    await assert.rejects(
      validateUrlWithDns('https://v6trick.attacker.example', {
        lookupAll: async () => [{ address: '::ffff:127.0.0.1', family: 6 }],
      }),
      (err) => err instanceof ValidationError && err.code === 'SSRF_BLOCKED_IP'
    );
  });

  it('returns DNS_FAILED when domain does not resolve', async () => {
    await assert.rejects(
      validateUrlWithDns('https://nonexistent.invalid', {
        lookupAll: async () => {
          const e = new Error('not found');
          e.code = 'ENOTFOUND';
          throw e;
        },
      }),
      (err) => err instanceof ValidationError && err.code === 'DNS_FAILED'
    );
  });
});
