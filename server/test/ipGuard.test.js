import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { checkHostname, checkIp, isBlockedIp } from '../src/security/ipGuard.js';

describe('ipGuard - IPv4 blocking', () => {
  const blockedIpv4 = [
    ['0.0.0.0', 'unspecified'],
    ['0.10.20.30', 'this network'],
    ['10.0.0.1', 'RFC1918 10/8'],
    ['10.255.255.255', 'RFC1918 10/8 end'],
    ['100.64.0.1', 'CGNAT'],
    ['100.100.100.200', 'Alibaba Cloud metadata'],
    ['100.127.255.254', 'CGNAT end'],
    ['127.0.0.1', 'loopback'],
    ['127.0.0.2', 'loopback alt'],
    ['127.255.255.254', 'loopback end'],
    ['169.254.0.1', 'link-local'],
    ['169.254.169.254', 'AWS/GCP/Azure metadata'],
    ['169.254.170.2', 'AWS ECS metadata'],
    ['172.16.0.1', 'RFC1918 172.16/12 start'],
    ['172.31.255.255', 'RFC1918 172.16/12 end'],
    ['192.0.0.1', 'IETF protocol'],
    ['192.0.2.1', 'TEST-NET-1'],
    ['192.88.99.1', '6to4 relay'],
    ['192.168.0.1', 'RFC1918 192.168/16'],
    ['192.168.1.254', 'RFC1918 router'],
    ['198.18.0.1', 'benchmarking'],
    ['198.51.100.1', 'TEST-NET-2'],
    ['203.0.113.1', 'TEST-NET-3'],
    ['224.0.0.1', 'multicast'],
    ['239.255.255.255', 'multicast end'],
    ['240.0.0.1', 'reserved'],
    ['255.255.255.255', 'broadcast'],
  ];

  for (const [ip, label] of blockedIpv4) {
    it(`blocks ${ip} (${label})`, () => {
      const result = checkIp(ip);
      assert.equal(result.blocked, true, `Expected ${ip} to be blocked`);
      assert.ok(result.reason, 'Expected a human-readable block reason');
    });
  }

  const allowedIpv4 = [
    '1.1.1.1',
    '8.8.8.8',
    '93.184.216.34',
    '172.15.255.255',
    '172.32.0.1',
    '100.63.255.255',
    '100.128.0.1',
    '192.167.255.255',
    '192.169.0.1',
  ];

  for (const ip of allowedIpv4) {
    it(`allows public IPv4 ${ip}`, () => {
      const result = checkIp(ip);
      assert.equal(result.blocked, false, `Expected ${ip} to be allowed, got: ${result.reason}`);
      assert.equal(result.version, 4);
    });
  }
});

describe('ipGuard - IPv6 blocking', () => {
  const blockedIpv6 = [
    ['::', 'unspecified'],
    ['::1', 'loopback'],
    ['0:0:0:0:0:0:0:1', 'expanded loopback'],
    ['[::1]', 'bracketed loopback'],
    ['::ffff:127.0.0.1', 'IPv4-mapped loopback dotted'],
    ['::ffff:7f00:1', 'IPv4-mapped loopback hex'],
    ['::ffff:169.254.169.254', 'IPv4-mapped metadata dotted'],
    ['::ffff:a9fe:a9fe', 'IPv4-mapped metadata hex'],
    ['::ffff:10.0.0.1', 'IPv4-mapped private 10/8'],
    ['::ffff:192.168.1.1', 'IPv4-mapped private 192.168/16'],
    ['::127.0.0.1', 'deprecated IPv4-compatible'],
    ['64:ff9b::127.0.0.1', 'NAT64 well-known'],
    ['64:ff9b:1::1', 'NAT64 local'],
    ['100::1', 'discard-only'],
    ['2001::1', 'Teredo'],
    ['2001:2::1', 'benchmarking'],
    ['2001:db8::1', 'documentation'],
    ['2002:7f00:1::', '6to4 embedded loopback'],
    ['fc00::1', 'ULA fc00'],
    ['fd00::1', 'ULA fd00'],
    ['fd00:ec2::254', 'AWS IPv6 metadata'],
    ['fe80::1', 'link-local'],
    ['fe80::1%eth0', 'link-local with zone ID'],
    ['fec0::1', 'deprecated site-local'],
    ['ff02::1', 'multicast'],
  ];

  for (const [ip, label] of blockedIpv6) {
    it(`blocks ${ip} (${label})`, () => {
      assert.equal(isBlockedIp(ip), true, `Expected ${ip} to be blocked`);
    });
  }

  const allowedIpv6 = [
    '2606:2800:220:1:248:1893:25c8:1946',
    '2001:4860:4860::8888',
    '2606:4700:4700::1111',
    '::ffff:93.184.216.34',
  ];

  for (const ip of allowedIpv6) {
    it(`allows public IPv6 ${ip}`, () => {
      const result = checkIp(ip);
      assert.equal(result.blocked, false, `Expected ${ip} to be allowed, got: ${result.reason}`);
    });
  }

  it('fails closed on empty or garbage strings', () => {
    assert.equal(isBlockedIp(''), true);
    assert.equal(isBlockedIp('not-an-ip'), true);
    assert.equal(isBlockedIp('999.999.999.999'), true);
    assert.equal(isBlockedIp('1::2::3'), true);
  });
});

describe('ipGuard - hostname blocking', () => {
  const blockedHosts = [
    'localhost',
    'LOCALHOST',
    'localhost.',
    'app.localhost',
    'printer.local',
    'metadata.google.internal',
    'metadata.goog',
    'service.internal',
    'intranet',
    'redis',
    '127.0.0.1',
    '[::1]',
  ];

  for (const host of blockedHosts) {
    it(`blocks hostname ${host}`, () => {
      assert.equal(checkHostname(host).blocked, true, `Expected ${host} to be blocked`);
    });
  }

  it('allows normal public domains', () => {
    assert.equal(checkHostname('example.com').blocked, false);
    assert.equal(checkHostname('sub.domain.example.org').blocked, false);
    assert.equal(checkHostname('wordpress.org.').blocked, false);
  });
});
