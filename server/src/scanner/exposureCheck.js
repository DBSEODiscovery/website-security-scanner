import { createFinding } from './findings.js';

const EXPOSURE_PATHS = [
  { path: '/wp-content/debug.log', type: 'debug_log', label: 'WordPress debug.log' },
  { path: '/debug.log', type: 'debug_log', label: 'Root debug.log' },
  { path: '/wp-content/uploads/', type: 'dir_listing', label: 'WordPress uploads directory' },
  { path: '/uploads/', type: 'dir_listing', label: 'Uploads directory' },
];

/**
 * Detect whether a response body actually looks like a PHP/WordPress debug.log file
 * (avoids false positives from custom HTML 404 pages returning HTTP 200).
 */
export function looksLikeDebugLog(body, contentType = '') {
  if (typeof body !== 'string' || body.trim().length < 20) return false;
  const lower = body.slice(0, 4000).toLowerCase();
  if (lower.includes('<!doctype html') || lower.includes('<html')) {
    return false;
  }
  const ct = String(contentType || '').toLowerCase();
  const isTextLike = ct.includes('text/plain') || ct.includes('octet-stream') || ct === '';

  const logPatterns = [
    /\[\d{2}-[A-Za-z]{3}-\d{4}\s+\d{2}:\d{2}:\d{2}[^\]]*\]/,
    /PHP (?:Fatal error|Warning|Notice|Deprecated|Parse error):/i,
    /WordPress database error/i,
    /Stack trace:\s*[\r\n]+#\d+/i,
  ];
  const matchCount = logPatterns.filter((re) => re.test(body.slice(0, 12000))).length;
  return matchCount >= 2 || (isTextLike && logPatterns[1].test(body.slice(0, 12000)));
}

/**
 * Detect Apache / Nginx / LiteSpeed / IIS open directory listing HTML.
 */
export function looksLikeDirectoryListing(body) {
  if (typeof body !== 'string' || body.length < 40) return false;
  const sample = body.slice(0, 8000);
  if (/<title>\s*Index of\s+\//i.test(sample)) return true;
  if (/<h1[^>]*>\s*Index of\s+\//i.test(sample)) return true;
  if (/Parent Directory/i.test(sample) && /(Last modified|\[DIR\]|\[TXT\]|\[IMG\]|Description)/i.test(sample)) {
    return true;
  }
  return false;
}

/**
 * Passively check a small list of common exposed files and directory listings via GET.
 */
export async function checkExposures(finalUrl, { fetchFn, timeoutMs = 6_000, maxBytes = 256 * 1024 }) {
  const findings = [];
  const couldNotCheck = [];
  const checkedPaths = [];

  let origin;
  let pathPrefix = '';
  try {
    const parsed = new URL(finalUrl);
    origin = parsed.origin;
    pathPrefix = parsed.pathname.replace(/\/+$/, '');
    if (!pathPrefix || pathPrefix === '/') pathPrefix = '';
  } catch {
    return { findings, couldNotCheck: ['Could not parse origin URL for exposure checks.'], checkedPaths };
  }

  const probes = [];
  if (pathPrefix) {
    probes.push(
      { path: `${pathPrefix}/wp-content/debug.log`, type: 'debug_log', label: 'WordPress debug.log' },
      { path: `${pathPrefix}/wp-content/uploads/`, type: 'dir_listing', label: 'WordPress uploads directory' }
    );
  }
  probes.push(...EXPOSURE_PATHS);

  for (const probe of probes) {
    const probeUrl = `${origin}${probe.path}`;
    try {
      const res = await fetchFn(probeUrl, {
        timeoutMs,
        maxBytes,
        maxRedirects: 2,
        truncateOnLimit: true,
      });

      checkedPaths.push({ path: probe.path, status: res.status });

      if (res.status !== 200) continue;

      if (probe.type === 'debug_log' && looksLikeDebugLog(res.body, res.headers?.['content-type'])) {
        const firstLine = res.body
          .split(/\r?\n/)
          .find((line) => line.trim().length > 0) || '';
        findings.push(
          createFinding({
            ruleId: 'exposed-debug-log',
            title: `Publicly accessible ${probe.label}`,
            severity: 'High',
            confidence: 'Confirmed',
            category: 'Exposure',
            evidence: {
              url: res.url || probeUrl,
              snippet: firstLine.slice(0, 260),
              detail: `HTTP ${res.status} returned real PHP/WordPress error log content.`,
            },
            risk: 'Debug logs frequently reveal full server file paths, plugin/theme names, SQL queries, stack traces, and sometimes API keys or usernames.',
            fix: {
              where: `Exact path on server: ${probe.path} (plus wp-config.php or .htaccess)`,
              exactFileKnown: true,
              steps: [
                `Delete or move ${probe.path} outside the public web root via Hosting File Manager or SFTP.`,
                'For WordPress, open wp-config.php and set WP_DEBUG_LOG to false (or point it to a path outside public_html).',
                'Block public access to .log files in .htaccess (Apache): <FilesMatch "\\.log$"> Require all denied </FilesMatch> or in Nginx: location ~* \\.log$ { deny all; }',
              ],
              verify: `Open ${probeUrl} in an incognito browser tab and confirm it returns 403 Forbidden or 404 Not Found.`,
            },
          })
        );
      }

      if (probe.type === 'dir_listing' && looksLikeDirectoryListing(res.body)) {
        findings.push(
          createFinding({
            ruleId: 'exposed-directory-listing',
            title: `Directory listing enabled on ${probe.path}`,
            severity: 'Medium',
            confidence: 'Confirmed',
            category: 'Exposure',
            evidence: {
              url: res.url || probeUrl,
              snippet: res.body.match(/<(?:title|h1)[^>]*>[^<]*Index of[^<]*<\/(?:title|h1)>/i)?.[0] || 'Index of / directory listing detected',
              detail: `HTTP ${res.status} exposed a browsable list of files and folders.`,
            },
            risk: 'Anyone can browse uploaded files, backup archives, private invoices, or old drafts stored inside this folder.',
            fix: {
              where: `Server config (.htaccess / Nginx config / hosting panel) for ${probe.path}`,
              exactFileKnown: false,
              steps: [
                'Apache / LiteSpeed: add "Options -Indexes" at the top of your root .htaccess file (or in the hosting panel under Directory Privacy / Indexes).',
                'Nginx: ensure "autoindex off;" is set in your server block.',
                'As an extra safeguard, place an empty index.php or index.html inside sensitive upload folders.',
              ],
              verify: `Open ${probeUrl} and confirm you see 403 Forbidden or a blank page instead of a file list.`,
            },
          })
        );
      }
    } catch (err) {
      couldNotCheck.push(`${probe.path}: ${err.message}`);
    }
  }

  return { findings, couldNotCheck, checkedPaths };
}
