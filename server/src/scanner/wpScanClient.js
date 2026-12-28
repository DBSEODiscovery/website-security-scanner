import { TtlCache } from './cache.js';
import { createFinding } from './findings.js';
import { compareVersions } from './wpVulnerability.js';

const WPSCAN_BASE_URL = 'https://wpscan.com/api/v3';
const TWENTY_FOUR_HOURS_MS = 24 * 60 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_FINDINGS_PER_COMPONENT = 5;

export const wpScanCache = new TtlCache({
  ttlMs: TWENTY_FOUR_HOURS_MS,
  maxEntries: 300,
});

const dailyTimestamps = [];

function canUseWpScanQuota(dailyLimit = 25) {
  const now = Date.now();
  while (dailyTimestamps.length > 0 && now - dailyTimestamps[0] >= DAY_MS) {
    dailyTimestamps.shift();
  }
  return dailyTimestamps.length < dailyLimit;
}

function recordWpScanCall() {
  dailyTimestamps.push(Date.now());
}

/**
 * Determine if an installed version is affected based on WPScan's `fixed_in` field.
 * If installedVersion is known and fixed_in exists: vulnerable when installed < fixed_in.
 * If fixed_in is null (unfixed): vulnerable.
 */
export function isWpScanVulnAffected(installedVersion, vuln) {
  if (!installedVersion) return true; // Caller labels "Possible, verify version"
  if (!vuln?.fixed_in) return true; // Unfixed vulnerability
  return compareVersions(installedVersion, vuln.fixed_in) < 0;
}

function extractCves(vuln) {
  const cves = vuln?.references?.cve;
  if (!Array.isArray(cves)) return [];
  return cves.map((c) => (String(c).startsWith('CVE-') ? String(c) : `CVE-${c}`));
}

/**
 * Optional secondary WordPress vulnerability lookup using WPScan API v3
 * (free tier: 25 req/day, no credit card). Deduplicates against WPVulnerability findings.
 */
export async function checkWpScanSecondary(wpInfo, options = {}) {
  const {
    apiToken = '',
    dailyLimit = 25,
    existingFindings = [],
    cache = wpScanCache,
    fetchImpl = fetch,
    timeoutMs = 8_000,
  } = options;

  if (!apiToken || !wpInfo?.isWordPress) {
    return { enabled: Boolean(apiToken), findings: [], couldNotCheck: [], cacheHits: 0, skipped: !apiToken };
  }

  // Track existing CVE IDs + component/fixed_in fingerprints to prevent duplicates
  const existingCves = new Set();
  for (const f of existingFindings) {
    const snippet = `${f.evidence?.snippet || ''} ${f.title || ''}`;
    const matches = snippet.match(/CVE-\d{4}-\d+/gi) || [];
    for (const m of matches) existingCves.add(m.toUpperCase());
  }

  const findings = [];
  const couldNotCheck = [];
  let cacheHits = 0;

  const targets = [];
  if (wpInfo.coreVersion) {
    const coreKey = wpInfo.coreVersion.replace(/\./g, '');
    targets.push({
      kind: 'core',
      slug: wpInfo.coreVersion,
      apiPath: `wordpresses/${encodeURIComponent(coreKey)}`,
      displayName: `WordPress ${wpInfo.coreVersion}`,
      version: wpInfo.coreVersion,
      versionSource: wpInfo.coreVersionSource,
    });
  }
  for (const plugin of wpInfo.plugins || []) {
    targets.push({
      kind: 'plugin',
      slug: plugin.slug,
      apiPath: `plugins/${encodeURIComponent(plugin.slug)}`,
      displayName: plugin.slug,
      version: plugin.version,
      versionSource: plugin.versionSource,
    });
  }
  for (const theme of wpInfo.themes || []) {
    targets.push({
      kind: 'theme',
      slug: theme.slug,
      apiPath: `themes/${encodeURIComponent(theme.slug)}`,
      displayName: theme.slug,
      version: theme.version,
      versionSource: theme.versionSource,
    });
  }

  for (const target of targets) {
    const cacheKey = `wpscan:${target.apiPath}`;
    let data = cache.get(cacheKey);

    if (data !== undefined) {
      cacheHits += 1;
    } else {
      if (!canUseWpScanQuota(dailyLimit)) {
        couldNotCheck.push(
          `WPScan daily free quota reached (${dailyLimit} requests/day); remaining checks skipped.`
        );
        break;
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        recordWpScanCall();
        const res = await fetchImpl(`${WPSCAN_BASE_URL}/${target.apiPath}`, {
          method: 'GET',
          signal: controller.signal,
          headers: {
            Authorization: `Token token=${apiToken}`,
            Accept: 'application/json',
          },
        });
        clearTimeout(timer);

        if (res.status === 404) {
          cache.set(cacheKey, null, TWENTY_FOUR_HOURS_MS);
          continue;
        }
        if (res.status === 429) {
          couldNotCheck.push('WPScan API rate limit reached (HTTP 429).');
          break;
        }
        if (res.status === 401 || res.status === 403) {
          couldNotCheck.push(`WPScan rejected API token (HTTP ${res.status}). Check WPSCAN_API_TOKEN.`);
          break;
        }
        if (!res.ok) {
          couldNotCheck.push(`WPScan ${target.kind} "${target.slug}": HTTP ${res.status}.`);
          continue;
        }

        const json = await res.json();
        data = json ? Object.values(json)[0] || null : null;
        cache.set(cacheKey, data, TWENTY_FOUR_HOURS_MS);
      } catch (err) {
        clearTimeout(timer);
        couldNotCheck.push(`WPScan ${target.kind} "${target.slug}": ${err.message}`);
        continue;
      }
    }

    if (!data || !Array.isArray(data.vulnerabilities)) continue;

    const displayName = data.friendly_name || target.displayName;
    const whereMap = {
      plugin: `WP Admin -> Plugins -> Installed Plugins (${displayName})`,
      theme: `WP Admin -> Appearance -> Themes (${displayName})`,
      core: 'WP Admin -> Dashboard -> Updates (WordPress Core)',
    };

    let addedForTarget = 0;
    for (const vuln of data.vulnerabilities) {
      if (addedForTarget >= MAX_FINDINGS_PER_COMPONENT) break;
      if (!isWpScanVulnAffected(target.version, vuln)) continue;

      const cves = extractCves(vuln);
      if (cves.some((c) => existingCves.has(c.toUpperCase()))) {
        continue; // Already reported by WPVulnerability
      }

      const versionKnown = Boolean(target.version);
      const refUrl = vuln?.references?.url?.[0] || 'https://wpscan.com/';
      const fixedVersion = vuln?.fixed_in || null;
      const cvssScore = Number.parseFloat(vuln?.cvss?.score || '');
      let severity = 'Medium';
      if (Number.isFinite(cvssScore)) {
        if (cvssScore >= 9.0) severity = 'Critical';
        else if (cvssScore >= 7.0) severity = 'High';
        else if (cvssScore >= 4.0) severity = 'Medium';
        else severity = 'Low';
      }

      findings.push(
        createFinding({
          ruleId: `wpscan-${target.kind}-${target.slug}`,
          title: `${versionKnown ? '' : 'Possible, verify version: '}${vuln.title || `${displayName} vulnerability`}`,
          severity,
          confidence: versionKnown ? 'Confirmed' : 'Possible',
          category:
            target.kind === 'core'
              ? 'WordPress Core'
              : `WordPress ${target.kind === 'plugin' ? 'Plugin' : 'Theme'}`,
          evidence: {
            url: refUrl,
            snippet: [
              'Source: WPScan',
              cves.length > 0 ? `Ref: ${cves.join(', ')}` : null,
              fixedVersion ? `Fixed in: ${fixedVersion}` : 'Fixed version: not listed',
              versionKnown
                ? `Detected version: ${target.version} (${target.versionSource || 'detected'})`
                : 'Installed version: Unknown',
            ]
              .filter(Boolean)
              .join(' | '),
            detail: vuln.description || 'Additional advisory reported by WPScan secondary database.',
          },
          risk: versionKnown
            ? `Detected version (${target.version}) is affected according to WPScan database.`
            : 'Installed version could not be confirmed externally. Verify your installed version in WP Admin.',
          fix: {
            where: whereMap[target.kind],
            exactFileKnown: false,
            steps: [
              ...(versionKnown ? [] : [`Open ${whereMap[target.kind]} to check your installed version.`]),
              fixedVersion
                ? `Update ${displayName} to version ${fixedVersion} or newer.`
                : `Check vendor guidance for ${displayName} and update or replace if unfixed.`,
              'Clear site cache after updating.',
            ],
            fixedVersion,
            verify: `Confirm ${displayName} is updated in ${whereMap[target.kind]} and run this scan again.`,
          },
        })
      );

      for (const c of cves) existingCves.add(c.toUpperCase());
      addedForTarget += 1;
    }
  }

  return { enabled: true, findings, couldNotCheck, cacheHits, skipped: false };
}
