import net from 'node:net';

/**
 * Strip IPv6 brackets and trailing DNS dots.
 */
export function stripHostDecorations(raw) {
  if (typeof raw !== 'string') return '';
  let host = raw.trim().toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  return host.replace(/\.+$/, '');
}

/**
 * Parse a strict dotted-quad IPv4 string into a 32-bit unsigned integer.
 * Returns null if invalid.
 */
export function parseIpv4ToInt(ip) {
  if (typeof ip !== 'string') return null;
  const parts = ip.split('.');
  if (parts.length !== 4) return null;

  let result = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null; // disallow ambiguous octal
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    result = ((result << 8) | octet) >>> 0;
  }
  return result;
}

function intToIpv4(num) {
  return [
    (num >>> 24) & 0xff,
    (num >>> 16) & 0xff,
    (num >>> 8) & 0xff,
    num & 0xff,
  ].join('.');
}

function ipv4InCidr(ipInt, cidrBase, prefixBits) {
  const baseInt = parseIpv4ToInt(cidrBase);
  if (baseInt === null) return false;
  if (prefixBits === 0) return true;
  const mask = (~((1 << (32 - prefixBits)) - 1)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

const BLOCKED_IPV4_RANGES = [
  { cidr: '0.0.0.0', prefix: 8, reason: 'Unspecified / "this network" address (RFC 1122)' },
  { cidr: '10.0.0.0', prefix: 8, reason: 'Private network address (RFC 1918)' },
  { cidr: '100.64.0.0', prefix: 10, reason: 'Carrier-grade NAT / shared address space (RFC 6598)' },
  { cidr: '127.0.0.0', prefix: 8, reason: 'Loopback / localhost address (RFC 1122)' },
  { cidr: '169.254.0.0', prefix: 16, reason: 'Link-local / cloud metadata address (RFC 3927)' },
  { cidr: '172.16.0.0', prefix: 12, reason: 'Private network address (RFC 1918)' },
  { cidr: '192.0.0.0', prefix: 24, reason: 'IETF protocol assignment address (RFC 6890)' },
  { cidr: '192.0.2.0', prefix: 24, reason: 'Documentation address TEST-NET-1 (RFC 5737)' },
  { cidr: '192.88.99.0', prefix: 24, reason: 'Deprecated 6to4 relay anycast address' },
  { cidr: '192.168.0.0', prefix: 16, reason: 'Private network address (RFC 1918)' },
  { cidr: '198.18.0.0', prefix: 15, reason: 'Benchmarking network address (RFC 2544)' },
  { cidr: '198.51.100.0', prefix: 24, reason: 'Documentation address TEST-NET-2 (RFC 5737)' },
  { cidr: '203.0.113.0', prefix: 24, reason: 'Documentation address TEST-NET-3 (RFC 5737)' },
  { cidr: '224.0.0.0', prefix: 4, reason: 'Multicast address (RFC 5771)' },
  { cidr: '240.0.0.0', prefix: 4, reason: 'Reserved future-use address (RFC 1112)' },
  { cidr: '255.255.255.255', prefix: 32, reason: 'Broadcast address' },
];

const CLOUD_METADATA_IPV4 = new Map([
  ['169.254.169.254', 'Cloud instance metadata endpoint (AWS/GCP/Azure/DO/Oracle)'],
  ['169.254.170.2', 'AWS ECS task metadata endpoint'],
  ['100.100.100.200', 'Alibaba Cloud metadata endpoint'],
]);

/**
 * Parse an IPv6 string (without brackets or zone id) into 8 16-bit unsigned integers.
 * Supports compressed `::` and trailing dotted-quad IPv4 (e.g. `::ffff:127.0.0.1`).
 * Returns null if invalid.
 */
export function parseIpv6ToHextets(rawIp) {
  if (typeof rawIp !== 'string' || rawIp.length === 0) return null;
  if (rawIp.includes('%')) return null; // Reject zone IDs like fe80::1%eth0

  const ip = rawIp.toLowerCase();
  const doubleColonParts = ip.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSegmentList = (segmentStr) => {
    if (!segmentStr) return [];
    const tokens = segmentStr.split(':');
    const hextets = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const token = tokens[i];
      if (!token) return null;
      if (token.includes('.')) {
        // Dotted-quad IPv4 is only valid as the final token
        if (i !== tokens.length - 1) return null;
        const v4Int = parseIpv4ToInt(token);
        if (v4Int === null) return null;
        hextets.push((v4Int >>> 16) & 0xffff, v4Int & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
        hextets.push(Number.parseInt(token, 16));
      }
    }
    return hextets;
  };

  const left = parseSegmentList(doubleColonParts[0]);
  if (left === null) return null;

  if (doubleColonParts.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = parseSegmentList(doubleColonParts[1]);
  if (right === null) return null;

  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;

  return [...left, ...new Array(missing).fill(0), ...right];
}

function hextetsPrefixMatch(hextets, prefixHextets, prefixBits) {
  let remaining = prefixBits;
  for (let i = 0; i < 8 && remaining > 0; i += 1) {
    const bits = Math.min(16, remaining);
    const mask = bits === 16 ? 0xffff : ((0xffff << (16 - bits)) & 0xffff);
    if ((hextets[i] & mask) !== ((prefixHextets[i] || 0) & mask)) {
      return false;
    }
    remaining -= bits;
  }
  return true;
}

function checkIpv4Int(ipInt) {
  const normalized = intToIpv4(ipInt);
  const metadataReason = CLOUD_METADATA_IPV4.get(normalized);
  if (metadataReason) {
    return { blocked: true, version: 4, normalized, reason: metadataReason };
  }
  for (const range of BLOCKED_IPV4_RANGES) {
    if (ipv4InCidr(ipInt, range.cidr, range.prefix)) {
      return { blocked: true, version: 4, normalized, reason: range.reason };
    }
  }
  return { blocked: false, version: 4, normalized, reason: null };
}

function checkIpv6Hextets(hextets, normalized) {
  // Exact match: :: (unspecified)
  if (hextets.every((h) => h === 0)) {
    return { blocked: true, version: 6, normalized, reason: 'Unspecified IPv6 address (::)' };
  }
  // Exact match: ::1 (loopback)
  if (hextets.slice(0, 7).every((h) => h === 0) && hextets[7] === 1) {
    return { blocked: true, version: 6, normalized, reason: 'IPv6 loopback / localhost address (::1)' };
  }
  // AWS IPv6 metadata endpoint: fd00:ec2::254
  if (
    hextets[0] === 0xfd00 &&
    hextets[1] === 0x0ec2 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0 &&
    hextets[6] === 0 &&
    hextets[7] === 0x0254
  ) {
    return {
      blocked: true,
      version: 6,
      normalized,
      reason: 'AWS IPv6 instance metadata endpoint (fd00:ec2::254)',
    };
  }

  // IPv4-mapped IPv6 (::ffff:0:0/96) -> evaluate the embedded IPv4 address
  if (hextetsPrefixMatch(hextets, [0, 0, 0, 0, 0, 0xffff], 96)) {
    const embeddedV4Int = ((hextets[6] << 16) | hextets[7]) >>> 0;
    const v4Result = checkIpv4Int(embeddedV4Int);
    if (v4Result.blocked) {
      return {
        blocked: true,
        version: 6,
        normalized,
        reason: `IPv4-mapped IPv6 (${v4Result.normalized}): ${v4Result.reason}`,
      };
    }
    return { blocked: false, version: 6, normalized, reason: null };
  }

  const blockedV6Ranges = [
    { prefix: [0, 0, 0, 0, 0, 0], bits: 96, reason: 'Deprecated IPv4-compatible IPv6 address (::/96)' },
    { prefix: [0x0064, 0xff9b, 0, 0, 0, 0], bits: 96, reason: 'NAT64 well-known prefix (64:ff9b::/96)' },
    { prefix: [0x0064, 0xff9b, 0x0001], bits: 48, reason: 'NAT64 local-use prefix (64:ff9b:1::/48)' },
    { prefix: [0x0100, 0, 0, 0], bits: 64, reason: 'IPv6 discard-only prefix (100::/64)' },
    { prefix: [0x2001, 0x0000], bits: 32, reason: 'Teredo tunneling prefix (2001::/32)' },
    { prefix: [0x2001, 0x0002, 0], bits: 48, reason: 'IPv6 benchmarking prefix (2001:2::/48)' },
    { prefix: [0x2001, 0x0db8], bits: 32, reason: 'IPv6 documentation prefix (2001:db8::/32)' },
    { prefix: [0x2002], bits: 16, reason: '6to4 tunneling prefix (2002::/16)' },
    { prefix: [0xfc00], bits: 7, reason: 'IPv6 unique local private address (fc00::/7)' },
    { prefix: [0xfe80], bits: 10, reason: 'IPv6 link-local address (fe80::/10)' },
    { prefix: [0xfec0], bits: 10, reason: 'Deprecated IPv6 site-local address (fec0::/10)' },
    { prefix: [0xff00], bits: 8, reason: 'IPv6 multicast address (ff00::/8)' },
  ];

  for (const range of blockedV6Ranges) {
    if (hextetsPrefixMatch(hextets, range.prefix, range.bits)) {
      return { blocked: true, version: 6, normalized, reason: range.reason };
    }
  }

  return { blocked: false, version: 6, normalized, reason: null };
}

/**
 * Check whether an IP string (IPv4 or IPv6, with or without brackets) is blocked for scanning.
 * Fails closed: unparseable/invalid IPs or zone-IDs are treated as blocked.
 */
export function checkIp(rawIp) {
  const cleaned = stripHostDecorations(rawIp);
  if (!cleaned) {
    return { blocked: true, version: 0, normalized: '', reason: 'Empty IP address' };
  }

  if (cleaned.includes('%')) {
    return { blocked: true, version: 6, normalized: cleaned, reason: 'IPv6 zone ID is not allowed' };
  }

  const family = net.isIP(cleaned);
  if (family === 4) {
    const v4Int = parseIpv4ToInt(cleaned);
    if (v4Int === null) {
      return { blocked: true, version: 4, normalized: cleaned, reason: 'Invalid IPv4 address' };
    }
    return checkIpv4Int(v4Int);
  }

  if (family === 6) {
    const hextets = parseIpv6ToHextets(cleaned);
    if (hextets === null) {
      return { blocked: true, version: 6, normalized: cleaned, reason: 'Invalid IPv6 address' };
    }
    return checkIpv6Hextets(hextets, cleaned);
  }

  // Fallback for valid dotted-quad or IPv6 strings net.isIP may treat differently
  const v4Int = parseIpv4ToInt(cleaned);
  if (v4Int !== null) {
    return checkIpv4Int(v4Int);
  }
  const hextets = parseIpv6ToHextets(cleaned);
  if (hextets !== null) {
    return checkIpv6Hextets(hextets, cleaned);
  }

  return { blocked: true, version: 0, normalized: cleaned, reason: 'Unrecognized or invalid IP address' };
}

export function isBlockedIp(rawIp) {
  return checkIp(rawIp).blocked;
}

const BLOCKED_EXACT_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'metadata.azure.com',
  'instance-data',
]);

const BLOCKED_HOST_SUFFIXES = [
  '.localhost',
  '.local',
  '.localdomain',
  '.internal',
  '.home.arpa',
];

/**
 * Block obvious internal / metadata / loopback hostnames before DNS resolution.
 */
export function checkHostname(rawHostname) {
  const host = stripHostDecorations(rawHostname);
  if (!host) {
    return { blocked: true, normalized: '', reason: 'Hostname is empty' };
  }
  if (host.includes('%')) {
    return { blocked: true, normalized: host, reason: 'Zone identifiers are not allowed in hostnames' };
  }
  if (BLOCKED_EXACT_HOSTNAMES.has(host)) {
    return { blocked: true, normalized: host, reason: `Blocked internal hostname (${host})` };
  }
  for (const suffix of BLOCKED_HOST_SUFFIXES) {
    if (host.endsWith(suffix)) {
      return { blocked: true, normalized: host, reason: `Blocked internal domain suffix (${suffix})` };
    }
  }
  // If it's an IP literal, validate it directly.
  if (net.isIP(host) !== 0) {
    const ipResult = checkIp(host);
    if (ipResult.blocked) {
      return { blocked: true, normalized: host, reason: ipResult.reason };
    }
    return { blocked: false, normalized: host, reason: null, isIpLiteral: true };
  }
  // Reject single-label hostnames (e.g. "redis", "backend", "db") to avoid LAN/container hits.
  if (!host.includes('.')) {
    return { blocked: true, normalized: host, reason: 'Single-label internal hostnames are not allowed' };
  }
  return { blocked: false, normalized: host, reason: null, isIpLiteral: false };
}
