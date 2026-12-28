import dns from 'node:dns';
import net from 'node:net';
import tls from 'node:tls';
import { checkIp } from '../security/ipGuard.js';
import { createSafeDnsLookup } from '../security/safeFetch.js';
import { validateUrlSyntax } from '../security/urlValidator.js';
import { createFinding } from './findings.js';

const EXPIRY_WARNING_DAYS = 14;
const EXPIRY_SOON_DAYS = 30;

/**
 * Perform a read-only, SSRF-protected TLS handshake to inspect the peer certificate
 * even if the certificate is expired, self-signed, or mismatched.
 */
export function inspectTlsCertificate(rawUrl, options = {}) {
  const { timeoutMs = 8_000, rawLookup = dns.lookup } = options;

  let target;
  try {
    target = validateUrlSyntax(rawUrl, { allowDefaultScheme: false });
  } catch (err) {
    return Promise.resolve({ checked: false, reason: err.message });
  }

  if (target.protocol !== 'https:') {
    return Promise.resolve({ checked: false, reason: 'Final URL uses HTTP (no TLS certificate).' });
  }

  const lookupFn = createSafeDnsLookup(rawLookup);

  return new Promise((resolve) => {
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };

    const socket = tls.connect({
      host: target.hostname,
      port: target.port,
      servername: net.isIP(target.hostname) ? undefined : target.hostname,
      lookup: lookupFn,
      // Read-only cert inspection: we MUST inspect expired/invalid certs to report them accurately.
      rejectUnauthorized: false,
    });

    const timer = setTimeout(() => {
      socket.destroy();
      finish({ checked: false, reason: `TLS handshake timed out after ${timeoutMs} ms.` });
    }, timeoutMs);

    socket.once('secureConnect', () => {
      if (socket.remoteAddress && checkIp(socket.remoteAddress).blocked) {
        socket.destroy();
        return finish({
          checked: false,
          reason: `Blocked connection to private IP (${socket.remoteAddress}).`,
        });
      }

      const cert = socket.getPeerCertificate(false);
      if (!cert || Object.keys(cert).length === 0) {
        socket.end();
        return finish({ checked: false, reason: 'Server did not present a TLS certificate.' });
      }

      const validToMs = cert.valid_to ? Date.parse(cert.valid_to) : NaN;
      const validFromMs = cert.valid_from ? Date.parse(cert.valid_from) : NaN;
      const now = Date.now();
      const daysUntilExpiry = Number.isFinite(validToMs)
        ? Math.floor((validToMs - now) / (1000 * 60 * 60 * 24))
        : null;

      const info = {
        checked: true,
        authorized: Boolean(socket.authorized),
        authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
        protocol: socket.getProtocol ? socket.getProtocol() : null,
        subjectCN: cert.subject?.CN || null,
        issuerCN: cert.issuer?.CN || cert.issuer?.O || null,
        validFrom: Number.isFinite(validFromMs) ? new Date(validFromMs).toISOString() : null,
        validTo: Number.isFinite(validToMs) ? new Date(validToMs).toISOString() : null,
        daysUntilExpiry,
        subjectAltName: cert.subjectaltname || null,
      };

      socket.end();
      return finish(info);
    });

    socket.once('error', (err) => {
      socket.destroy();
      finish({
        checked: false,
        reason: err.message || 'TLS connection failed.',
      });
    });
  });
}

function getHeader(headers, name) {
  if (!headers) return '';
  const value = headers[name.toLowerCase()];
  if (Array.isArray(value)) return value.join(', ');
  return typeof value === 'string' ? value.trim() : '';
}

/**
 * Analyze HTTPS usage, TLS certificate health, and HTTP security headers.
 */
export function analyzeSslAndHeaders({ initialUrl, finalUrl, headers, tlsInfo }) {
  const findings = [];
  const notes = [];
  const couldNotCheck = [];

  const isHttps = finalUrl.startsWith('https://');
  const startedHttp = initialUrl && initialUrl.startsWith('http://');

  if (!isHttps) {
    findings.push(
      createFinding({
        ruleId: 'no-https',
        title: 'Site is served over unencrypted HTTP',
        severity: 'High',
        confidence: 'Confirmed',
        category: 'SSL',
        evidence: {
          url: finalUrl,
          snippet: `Final URL: ${finalUrl}`,
          detail: 'The site did not redirect to HTTPS.',
        },
        risk: 'Traffic between visitors and your site (including passwords, cookies, and form data) can be read or modified by anyone on the network. Browsers also mark HTTP sites as "Not Secure".',
        fix: {
          where: 'Hosting panel (SSL/TLS settings) or server config (.htaccess / Nginx)',
          exactFileKnown: false,
          steps: [
            'Enable a free SSL certificate (for example Let\'s Encrypt or Cloudflare SSL) in your hosting control panel.',
            'Add a permanent HTTP-to-HTTPS redirect (301) in your web server config, .htaccess, or Cloudflare "Always Use HTTPS".',
            'Update your site URL settings (for WordPress: Settings -> General -> Site Address & WordPress Address to https://).',
          ],
          verify: 'Visit the http:// URL and confirm it redirects to https:// with a valid padlock in the browser.',
        },
      })
    );
  } else {
    if (startedHttp) {
      notes.push('HTTP redirected to HTTPS.');
    }

    if (!tlsInfo || !tlsInfo.checked) {
      couldNotCheck.push(tlsInfo?.reason || 'TLS certificate details could not be read.');
    } else {
      // Trust/chain validation
      if (!tlsInfo.authorized) {
        const errCode = tlsInfo.authorizationError || 'UNKNOWN_TLS_ERROR';
        const isExpired = errCode.includes('EXPIRED');
        findings.push(
          createFinding({
            ruleId: isExpired ? 'ssl-expired' : 'ssl-untrusted',
            title: isExpired
              ? 'SSL certificate has expired'
              : 'SSL certificate is invalid or untrusted',
            severity: 'Critical',
            confidence: 'Confirmed',
            category: 'SSL',
            evidence: {
              url: finalUrl,
              snippet: `TLS error: ${errCode}${tlsInfo.validTo ? ` | Valid to: ${tlsInfo.validTo}` : ''}`,
              detail: `Issuer: ${tlsInfo.issuerCN || 'Unknown'} | Subject: ${tlsInfo.subjectCN || 'Unknown'}`,
            },
            risk: 'Modern browsers show a full-page security warning blocking visitors from opening the site, and encrypted connections cannot be verified against tampering.',
            fix: {
              where: 'Hosting panel (SSL/TLS / Let\'s Encrypt) or reverse proxy / CDN config',
              exactFileKnown: false,
              steps: [
                'Renew or reissue the SSL certificate via your hosting panel or Certbot/AutoSSL.',
                'Ensure the certificate covers your exact domain (and www subdomain if used) and includes the full intermediate chain.',
                'Enable automatic certificate renewal so it does not expire again.',
              ],
              verify: 'Scan again and confirm zero TLS errors in SSL and headers.',
            },
          })
        );
      } else if (typeof tlsInfo.daysUntilExpiry === 'number') {
        if (tlsInfo.daysUntilExpiry < 0) {
          findings.push(
            createFinding({
              ruleId: 'ssl-expired',
              title: 'SSL certificate has expired',
              severity: 'Critical',
              confidence: 'Confirmed',
              category: 'SSL',
              evidence: {
                url: finalUrl,
                snippet: `Valid to: ${tlsInfo.validTo} (${Math.abs(tlsInfo.daysUntilExpiry)} days ago)`,
                detail: `Issuer: ${tlsInfo.issuerCN || 'Unknown'}`,
              },
              risk: 'Visitors will see browser security warnings and automated API clients will reject connections.',
              fix: {
                where: 'Hosting panel (SSL/TLS settings) or Certbot / AutoSSL',
                exactFileKnown: false,
                steps: [
                  'Renew the SSL certificate immediately in your hosting panel or via Certbot.',
                  'Turn on automatic renewal.',
                ],
                verify: 'Scan again and confirm the new expiry date is at least 30 days away.',
              },
            })
          );
        } else if (tlsInfo.daysUntilExpiry <= EXPIRY_WARNING_DAYS) {
          findings.push(
            createFinding({
              ruleId: 'ssl-expiring-soon',
              title: `SSL certificate expires in ${tlsInfo.daysUntilExpiry} days`,
              severity: 'Medium',
              confidence: 'Confirmed',
              category: 'SSL',
              evidence: {
                url: finalUrl,
                snippet: `Valid to: ${tlsInfo.validTo} (${tlsInfo.daysUntilExpiry} days remaining)`,
                detail: `Issuer: ${tlsInfo.issuerCN || 'Unknown'}`,
              },
              risk: 'If auto-renewal fails, the site will go offline with browser warnings once the certificate expires.',
              fix: {
                where: 'Hosting panel (SSL/TLS / AutoSSL) or server Certbot cron job',
                exactFileKnown: false,
                steps: [
                  'Check why auto-renewal has not already renewed the certificate.',
                  'Run a manual renewal now and confirm scheduled renewal works.',
                ],
                verify: 'Run this scan again and confirm the expiry date moved forward.',
              },
            })
          );
        } else if (tlsInfo.daysUntilExpiry <= EXPIRY_SOON_DAYS) {
          findings.push(
            createFinding({
              ruleId: 'ssl-expiring-30d',
              title: `SSL certificate expires within 30 days (${tlsInfo.daysUntilExpiry} days left)`,
              severity: 'Low',
              confidence: 'Confirmed',
              category: 'SSL',
              evidence: {
                url: finalUrl,
                snippet: `Valid to: ${tlsInfo.validTo}`,
                detail: `Issuer: ${tlsInfo.issuerCN || 'Unknown'}`,
              },
              risk: 'Short remaining lifetime is usually fine when auto-renewal is active, but worth double-checking.',
              fix: {
                where: 'Hosting panel (SSL/TLS settings)',
                exactFileKnown: false,
                steps: [
                  'Confirm AutoSSL / Let\'s Encrypt auto-renewal is enabled and has no failed renewal logs.',
                ],
                verify: 'Check again within 2 weeks to confirm the certificate renewed.',
              },
            })
          );
        }
      }

      // Legacy TLS protocol check
      if (tlsInfo.protocol === 'TLSv1' || tlsInfo.protocol === 'TLSv1.1') {
        findings.push(
          createFinding({
            ruleId: 'tls-legacy-protocol',
            title: `Outdated TLS protocol enabled (${tlsInfo.protocol})`,
            severity: 'Medium',
            confidence: 'Confirmed',
            category: 'SSL',
            evidence: {
              url: finalUrl,
              snippet: `Negotiated protocol: ${tlsInfo.protocol}`,
              detail: 'TLS 1.0 and 1.1 are deprecated and insecure.',
            },
            risk: 'Older TLS versions have known cryptographic weaknesses and are deprecated by major browsers.',
            fix: {
              where: 'Hosting panel / CDN SSL settings / Nginx or Apache TLS config',
              exactFileKnown: false,
              steps: [
                'Set the minimum TLS version to TLS 1.2 (prefer TLS 1.2 + TLS 1.3).',
                'Disable TLS 1.0 and TLS 1.1 in your server or Cloudflare dashboard.',
              ],
              verify: 'Scan again and confirm TLS 1.2 or TLS 1.3 is negotiated.',
            },
          })
        );
      }
    }

    // HSTS header (HTTPS only)
    const hsts = getHeader(headers, 'strict-transport-security');
    if (!hsts) {
      findings.push(
        createFinding({
          ruleId: 'missing-hsts',
          title: 'Missing Strict-Transport-Security (HSTS) header',
          severity: 'Medium',
          confidence: 'Confirmed',
          category: 'Headers',
          evidence: {
            url: finalUrl,
            snippet: 'Header strict-transport-security is not present.',
            detail: 'HTTPS response lacks HSTS.',
          },
          risk: 'Without HSTS, a visitor typing the plain domain or clicking an http:// link could be intercepted and downgraded to HTTP before redirecting.',
          fix: {
            where: 'Server config (.htaccess / Nginx / hosting headers / Cloudflare)',
            exactFileKnown: false,
            steps: [
              'Only after confirming HTTPS works cleanly across your site and subdomains, add the header: Strict-Transport-Security: max-age=31536000; includeSubDomains',
              'In Apache (.htaccess): Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"',
              'In Nginx: add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
            ],
            verify: 'Scan again or inspect response headers in browser DevTools -> Network.',
          },
        })
      );
    } else {
      const maxAgeMatch = hsts.match(/max-age\s*=\s*(\d+)/i);
      const maxAge = maxAgeMatch ? Number.parseInt(maxAgeMatch[1], 10) : 0;
      if (maxAge < 15_552_000) {
        findings.push(
          createFinding({
            ruleId: 'weak-hsts',
            title: 'HSTS max-age is shorter than recommended (6 months)',
            severity: 'Low',
            confidence: 'Confirmed',
            category: 'Headers',
            evidence: {
              url: finalUrl,
              snippet: `Strict-Transport-Security: ${hsts}`,
              detail: `Parsed max-age: ${maxAge} seconds.`,
            },
            risk: 'A short HSTS duration reduces protection against SSL-stripping attacks for returning visitors.',
            fix: {
              where: 'Server config (.htaccess / Nginx / Cloudflare HSTS settings)',
              exactFileKnown: false,
              steps: [
                'Increase max-age to at least 15552000 (6 months) or 31536000 (1 year).',
              ],
              verify: 'Scan again and check that max-age is at least 15552000.',
            },
          })
        );
      }
    }
  }

  // Content-Security-Policy
  const csp = getHeader(headers, 'content-security-policy');
  if (!csp) {
    findings.push(
      createFinding({
        ruleId: 'missing-csp',
        title: 'Missing Content-Security-Policy (CSP) header',
        severity: 'Medium',
        confidence: 'Confirmed',
        category: 'Headers',
        evidence: {
          url: finalUrl,
          snippet: 'Header content-security-policy is not present.',
          detail: 'No CSP restricts where scripts, iframes, and styles can load from.',
        },
        risk: 'Without CSP, if a cross-site scripting (XSS) flaw or injected script exists, browsers will execute scripts from untrusted external domains.',
        fix: {
          where: 'Server config (.htaccess / Nginx / CDN headers / WordPress security plugin)',
          exactFileKnown: false,
          steps: [
            'Start with Content-Security-Policy-Report-Only so you can monitor violations without breaking legitimate scripts.',
            'List only trusted domains for script-src, style-src, img-src, and frame-ancestors.',
            'Once clean in browser console, switch from Report-Only to enforced Content-Security-Policy.',
          ],
          verify: 'Scan again and confirm the Content-Security-Policy header appears on the main page.',
        },
      })
    );
  }

  // Clickjacking protection (X-Frame-Options or CSP frame-ancestors)
  const xfo = getHeader(headers, 'x-frame-options');
  const hasFrameAncestors = /frame-ancestors\s+/i.test(csp);
  if (!xfo && !hasFrameAncestors) {
    findings.push(
      createFinding({
        ruleId: 'missing-xfo',
        title: 'Missing clickjacking protection (X-Frame-Options / frame-ancestors)',
        severity: 'Low',
        confidence: 'Confirmed',
        category: 'Headers',
        evidence: {
          url: finalUrl,
          snippet: 'Neither X-Frame-Options nor CSP frame-ancestors is set.',
          detail: 'Other websites could embed this page inside an iframe.',
        },
        risk: 'Attackers can overlay invisible frames over your site to trick visitors into clicking buttons they did not intend to click (clickjacking).',
        fix: {
          where: 'Server config (.htaccess / Nginx / hosting headers)',
          exactFileKnown: false,
          steps: [
            'Add X-Frame-Options: SAMEORIGIN (or DENY if your site never embeds itself in iframes).',
            'Optionally also add frame-ancestors \'self\' in your Content-Security-Policy header.',
          ],
          verify: 'Check response headers and run the scan again.',
        },
      })
    );
  }

  // X-Content-Type-Options
  const xcto = getHeader(headers, 'x-content-type-options');
  if (xcto.toLowerCase() !== 'nosniff') {
    findings.push(
      createFinding({
        ruleId: 'missing-xcto',
        title: 'Missing X-Content-Type-Options: nosniff header',
        severity: 'Low',
        confidence: 'Confirmed',
        category: 'Headers',
        evidence: {
          url: finalUrl,
          snippet: xcto ? `X-Content-Type-Options: ${xcto}` : 'Header x-content-type-options is not present.',
          detail: 'Expected value: nosniff.',
        },
        risk: 'Without nosniff, browsers may try to guess file types (MIME sniffing), which can turn uploaded non-script files into executable scripts in some browsers.',
        fix: {
          where: 'Server config (.htaccess / Nginx / hosting headers)',
          exactFileKnown: false,
          steps: [
            'Apache (.htaccess): Header always set X-Content-Type-Options "nosniff"',
            'Nginx: add_header X-Content-Type-Options "nosniff" always;',
          ],
          verify: 'Run the scan again and confirm X-Content-Type-Options is set to nosniff.',
        },
      })
    );
  }

  // Referrer-Policy
  const referrerPolicy = getHeader(headers, 'referrer-policy');
  if (!referrerPolicy) {
    findings.push(
      createFinding({
        ruleId: 'missing-referrer-policy',
        title: 'Missing Referrer-Policy header',
        severity: 'Low',
        confidence: 'Confirmed',
        category: 'Headers',
        evidence: {
          url: finalUrl,
          snippet: 'Header referrer-policy is not present.',
          detail: 'Recommended: strict-origin-when-cross-origin.',
        },
        risk: 'Full page URLs (including query parameters) may be shared with third-party sites when users click outbound links.',
        fix: {
          where: 'Server config (.htaccess / Nginx / hosting headers)',
          exactFileKnown: false,
          steps: [
            'Set Referrer-Policy: strict-origin-when-cross-origin in your server or CDN response headers.',
          ],
          verify: 'Run the scan again and confirm the Referrer-Policy header is present.',
        },
      })
    );
  }

  // Permissions-Policy
  const permissionsPolicy = getHeader(headers, 'permissions-policy');
  if (!permissionsPolicy) {
    findings.push(
      createFinding({
        ruleId: 'missing-permissions-policy',
        title: 'Missing Permissions-Policy header',
        severity: 'Info',
        confidence: 'Confirmed',
        category: 'Headers',
        evidence: {
          url: finalUrl,
          snippet: 'Header permissions-policy is not present.',
          detail: 'No explicit restriction on browser APIs like camera, microphone, or geolocation.',
        },
        risk: 'If untrusted third-party scripts load on your page, they are not explicitly restricted from requesting browser features like geolocation or camera.',
        fix: {
          where: 'Server config (.htaccess / Nginx / CDN headers)',
          exactFileKnown: false,
          steps: [
            'Add a Permissions-Policy header disabling features you do not use, e.g.: Permissions-Policy: camera=(), microphone=(), geolocation=()',
          ],
          verify: 'Run the scan again and confirm the header is returned.',
        },
      })
    );
  }

  // Server version / X-Powered-By leakage
  const serverHeader = getHeader(headers, 'server');
  const poweredBy = getHeader(headers, 'x-powered-by');
  if (poweredBy || /\d+\.\d+/.test(serverHeader)) {
    const leaked = [
      serverHeader ? `Server: ${serverHeader}` : null,
      poweredBy ? `X-Powered-By: ${poweredBy}` : null,
    ].filter(Boolean);
    findings.push(
      createFinding({
        ruleId: 'server-version-leak',
        title: 'Server or runtime version exposed in HTTP headers',
        severity: 'Low',
        confidence: 'Confirmed',
        category: 'Headers',
        evidence: {
          url: finalUrl,
          snippet: leaked.join(' | '),
          detail: 'Response headers reveal backend software or version numbers.',
        },
        risk: 'Sharing exact software versions helps attackers quickly match known vulnerabilities against your server stack.',
        fix: {
          where: 'Server config (php.ini / Apache httpd.conf / Nginx nginx.conf / Express app)',
          exactFileKnown: false,
          steps: [
            'In PHP (php.ini): set expose_php = Off.',
            'In Apache: set ServerTokens Prod and ServerSignature Off.',
            'In Nginx: set server_tokens off;.',
            'In Node.js/Express: call app.disable("x-powered-by").',
          ],
          verify: 'Run the scan again and confirm version numbers are no longer returned in headers.',
        },
      })
    );
  }

  return { findings, notes, couldNotCheck };
}
