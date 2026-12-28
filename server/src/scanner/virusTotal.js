import { TtlCache } from './cache.js';
import { createFinding } from './findings.js';

const VT_BASE_URL = 'https://www.virustotal.com/api/v3';
const ONE_HOUR_MS = 60 * 60 * 1000;
const MINUTE_MS = 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;

export const vtCache = new TtlCache({
  ttlMs: ONE_HOUR_MS,
  maxEntries: 500,
});

function defaultSleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function normalizeCacheKey(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    parsed.hash = '';
    return parsed.href;
  } catch {
    return String(rawUrl || '').trim();
  }
}

function extractGuiUrl(analysisId) {
  // Real VirusTotal analysis IDs look like: "u-<64-char-sha256>-<timestamp_hex>"
  const match = String(analysisId || '').match(/^u-([0-9a-f]{64})-/i);
  if (match) {
    return `https://www.virustotal.com/gui/url/${match[1]}`;
  }
  return 'https://www.virustotal.com/';
}

/**
 * Serialized queue enforcing VirusTotal free-tier limits:
 * - maxPerMinute (default 4 req/min across BOTH POST submit and GET polling)
 * - maxPerDay (default 500 req/day across rolling UTC day)
 */
export class VirusTotalRateQueue {
  constructor({
    maxPerMinute = 4,
    maxPerDay = 500,
    nowFn = () => Date.now(),
    sleepFn = defaultSleep,
  } = {}) {
    this.maxPerMinute = maxPerMinute;
    this.maxPerDay = maxPerDay;
    this.nowFn = nowFn;
    this.sleepFn = sleepFn;
    this.minuteTimestamps = [];
    this.dailyTimestamps = [];
    this.chain = Promise.resolve();
  }

  _prune() {
    const now = this.nowFn();
    this.minuteTimestamps = this.minuteTimestamps.filter((ts) => now - ts < MINUTE_MS);
    this.dailyTimestamps = this.dailyTimestamps.filter((ts) => now - ts < DAY_MS);
  }

  getQuotaSnapshot() {
    this._prune();
    return {
      usedLastMinute: this.minuteTimestamps.length,
      maxPerMinute: this.maxPerMinute,
      usedToday: this.dailyTimestamps.length,
      maxPerDay: this.maxPerDay,
    };
  }

  schedule(taskFn, { onWait = () => {}, isAborted = () => false, maxWaitMs = 90_000 } = {}) {
    const run = async () => {
      if (isAborted()) {
        throw new Error('Scan cancelled while waiting for VirusTotal queue.');
      }

      this._prune();
      if (this.dailyTimestamps.length >= this.maxPerDay) {
        const err = new Error(
          `Daily VirusTotal free limit reached (${this.maxPerDay} requests/day).`
        );
        err.code = 'VT_DAILY_LIMIT';
        throw err;
      }

      if (this.minuteTimestamps.length >= this.maxPerMinute) {
        const oldest = this.minuteTimestamps[0];
        const waitMs = Math.max(250, MINUTE_MS - (this.nowFn() - oldest) + 250);
        if (waitMs > maxWaitMs) {
          const err = new Error(
            `VirusTotal rate limit queue wait (${Math.ceil(waitMs / 1000)}s) exceeded max wait time.`
          );
          err.code = 'VT_WAIT_TIMEOUT';
          throw err;
        }
        onWait(
          waitMs,
          `Waiting for VirusTotal limit (${Math.ceil(waitMs / 1000)}s) — free tier allows ${this.maxPerMinute} requests/minute.`
        );
        await this.sleepFn(waitMs);
        if (isAborted()) {
          throw new Error('Scan cancelled while waiting for VirusTotal limit.');
        }
      }

      // Reserve slot right before issuing the real HTTP call
      const now = this.nowFn();
      this.minuteTimestamps.push(now);
      this.dailyTimestamps.push(now);
      return taskFn();
    };

    const next = this.chain.then(run, run);
    // Keep queue alive even when an individual call rejects
    this.chain = next.catch(() => {});
    return next;
  }
}

export const vtQueue = new VirusTotalRateQueue({
  maxPerMinute: 4,
  maxPerDay: 500,
});

export function applyVtQueueLimits({ maxPerMinute, maxPerDay } = {}) {
  if (Number.isFinite(maxPerMinute) && maxPerMinute > 0) {
    vtQueue.maxPerMinute = maxPerMinute;
  }
  if (Number.isFinite(maxPerDay) && maxPerDay > 0) {
    vtQueue.maxPerDay = maxPerDay;
  }
}

function parseEngineFlags(results = {}, targetCategories = ['malicious', 'suspicious']) {
  const flagged = [];
  for (const [key, entry] of Object.entries(results || {})) {
    const category = String(entry?.category || '').toLowerCase();
    if (targetCategories.includes(category)) {
      flagged.push({
        engine: entry?.engine_name || key,
        category,
        result: entry?.result || category,
      });
    }
  }
  return flagged;
}

/**
 * Convert a completed VirusTotal analysis payload into standardized findings + summary.
 * Built directly from the real VT API v3 response logged during Phase 4.
 */
export function buildVirusTotalResult({ targetUrl, analysisId, attributes, fromCache = false }) {
  const stats = attributes?.stats || {};
  const malicious = Number(stats.malicious || 0);
  const suspicious = Number(stats.suspicious || 0);
  const harmless = Number(stats.harmless || 0);
  const undetected = Number(stats.undetected || 0);
  const timeout = Number(stats.timeout || 0) + Number(stats.confirmed_timeout || 0);
  const failure = Number(stats.failure || 0);
  const totalEngines = malicious + suspicious + harmless + undetected;
  const guiUrl = extractGuiUrl(analysisId);

  const findings = [];

  if (malicious > 0) {
    const maliciousEngines = parseEngineFlags(attributes?.results, ['malicious']);
    const suspiciousEngines = parseEngineFlags(attributes?.results, ['suspicious']);
    const severity = malicious >= 3 ? 'Critical' : 'High';
    const confidence = malicious >= 2 ? 'Confirmed' : 'Suspicious';
    const engineList = [...maliciousEngines, ...suspiciousEngines]
      .slice(0, 8)
      .map((e) => `${e.engine}: ${e.result}`)
      .join(', ');

    findings.push(
      createFinding({
        ruleId: 'virustotal-malicious',
        title: `VirusTotal flagged URL (${malicious}/${totalEngines} malicious${suspicious ? `, ${suspicious} suspicious` : ''})`,
        severity,
        confidence,
        category: 'Reputation',
        evidence: {
          url: guiUrl,
          snippet: engineList || `${malicious} engine(s) reported malicious`,
          detail: `Target URL: ${targetUrl} | Harmless: ${harmless}, Undetected: ${undetected}, Timeout: ${timeout}, Failure: ${failure}.`,
        },
        risk:
          malicious >= 2
            ? 'Multiple security vendors flagged this URL as malicious (phishing, malware distribution, or spam). Visitors may be blocked by browsers or antivirus software.'
            : 'One security vendor flagged this URL. Single-engine flags can sometimes be false positives, so inspect the VirusTotal report and verify your site files.',
        fix: {
          where: 'Hosting panel / CMS files / VirusTotal vendor dispute (if false positive)',
          exactFileKnown: false,
          steps: [
            `Open the VirusTotal report (${guiUrl}) to see which security vendor(s) flagged the URL and why.`,
            'Review the other findings in this scan (hidden iframes, obfuscated JS, cloaking, outdated WordPress plugins) for root causes.',
            'If your site was hacked, clean the infected files, update WordPress/plugins/themes, and change all admin, FTP, and DB passwords.',
            'If it is a false positive on a clean site, submit a re-analysis or vendor appeal through the vendor link on VirusTotal.',
          ],
          verify: 'After cleanup or appeal, re-scan here once the 1-hour cache expires or re-analyze on VirusTotal.',
        },
      })
    );
  } else if (suspicious > 0) {
    const suspiciousEngines = parseEngineFlags(attributes?.results, ['suspicious']);
    const engineList = suspiciousEngines
      .slice(0, 8)
      .map((e) => `${e.engine}: ${e.result}`)
      .join(', ');

    findings.push(
      createFinding({
        ruleId: 'virustotal-suspicious',
        title: `VirusTotal marked URL suspicious (${suspicious}/${totalEngines} vendor(s))`,
        severity: 'Medium',
        confidence: 'Suspicious',
        category: 'Reputation',
        evidence: {
          url: guiUrl,
          snippet: engineList || `${suspicious} engine(s) reported suspicious`,
          detail: `Target URL: ${targetUrl} | Malicious: 0, Harmless: ${harmless}, Undetected: ${undetected}.`,
        },
        risk: 'No vendor confirmed outright malware, but at least one vendor marked the URL suspicious. Review manually to rule out spam or false positives.',
        fix: {
          where: 'VirusTotal report and site templates/scripts',
          exactFileKnown: false,
          steps: [
            `Review the flagging vendor(s) on VirusTotal (${guiUrl}).`,
            'Audit recent website changes, external scripts, and outbound redirects.',
          ],
          verify: 'Re-check after cleaning any suspicious content or appealing a false positive.',
        },
      })
    );
  }

  return {
    checked: true,
    fromCache,
    analysisId,
    guiUrl,
    date: attributes?.date ? new Date(attributes.date * 1000).toISOString() : null,
    stats: {
      malicious,
      suspicious,
      harmless,
      undetected,
      timeout,
      failure,
      totalEngines,
    },
    findings,
    couldNotCheck: [],
  };
}

/**
 * Submit a URL to VirusTotal API v3 and poll until `completed`.
 * Respects 1-hour caching, serialized 4 req/min & 500/day queue, and explicit 429 handling.
 */
export async function checkVirusTotal(rawUrl, options = {}) {
  const {
    apiKey = '',
    cache = vtCache,
    queue = vtQueue,
    fetchImpl = fetch,
    sleepImpl = defaultSleep,
    onProgress = () => {},
    isAborted = () => false,
    timeoutMs = 10_000,
    initialPollDelayMs = 4_000,
    pollDelaysMs = [5_000, 8_000, 10_000],
  } = options;

  if (!apiKey) {
    return {
      checked: false,
      fromCache: false,
      findings: [],
      couldNotCheck: ['VirusTotal API key (VT_API_KEY) is not configured on the server.'],
    };
  }

  const cacheKey = normalizeCacheKey(rawUrl);
  const cached = cache.get(cacheKey);
  if (cached) {
    return { ...cached, fromCache: true };
  }

  const doVtFetch = async (url, init = {}) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetchImpl(url, {
        ...init,
        signal: controller.signal,
        headers: {
          'x-apikey': apiKey,
          Accept: 'application/json',
          ...(init.headers || {}),
        },
      });
      return response;
    } catch (err) {
      if (err.name === 'AbortError') {
        throw new Error(`VirusTotal API timed out after ${timeoutMs} ms.`);
      }
      throw new Error(`VirusTotal API network error: ${err.message}`);
    } finally {
      clearTimeout(timer);
    }
  };

  const handleHttpError = async (response, stageLabel) => {
    if (response.status === 429) {
      const retryAfter = response.headers?.get?.('retry-after');
      const retryText = retryAfter ? ` Retry after ${retryAfter}s.` : '';
      const err = new Error(
        `VirusTotal rate limit reached (HTTP 429) during ${stageLabel}.${retryText} Free tier allows 4 requests/minute and 500/day.`
      );
      err.code = 'VT_RATE_LIMITED';
      throw err;
    }
    if (response.status === 401 || response.status === 403) {
      const err = new Error(
        `VirusTotal rejected the API key (HTTP ${response.status}). Check VT_API_KEY in server/.env.`
      );
      err.code = 'VT_AUTH_ERROR';
      throw err;
    }
    const err = new Error(`VirusTotal returned HTTP ${response.status} during ${stageLabel}.`);
    err.code = 'VT_HTTP_ERROR';
    throw err;
  };

  try {
    // 1. Submit URL via POST /api/v3/urls (queued!)
    const submitData = await queue.schedule(
      async () => {
        onProgress('Submitting URL to VirusTotal...');
        const response = await doVtFetch(`${VT_BASE_URL}/urls`, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ url: cacheKey }).toString(),
        });
        if (!response.ok) {
          await handleHttpError(response, 'URL submission');
        }
        return response.json();
      },
      {
        onWait: (_, msg) => onProgress(msg),
        isAborted,
      }
    );

    const analysisId = submitData?.data?.id;
    if (!analysisId) {
      return {
        checked: false,
        fromCache: false,
        findings: [],
        couldNotCheck: ['VirusTotal did not return an analysis ID.'],
      };
    }

    // 2. Poll GET /api/v3/analyses/{id} until status === 'completed'
    const delays = [initialPollDelayMs, ...pollDelaysMs];
    let lastStatus = 'queued';

    for (let attempt = 0; attempt < delays.length; attempt += 1) {
      if (isAborted()) {
        return {
          checked: false,
          fromCache: false,
          findings: [],
          couldNotCheck: ['Scan cancelled before VirusTotal analysis completed.'],
        };
      }

      const delay = delays[attempt];
      if (delay > 0) {
        onProgress(`Waiting ${Math.ceil(delay / 1000)}s for VirusTotal analysis (check ${attempt + 1}/${delays.length})...`);
        await sleepImpl(delay);
      }

      const analysisJson = await queue.schedule(
        async () => {
          onProgress(`Polling VirusTotal result (${attempt + 1}/${delays.length})...`);
          const response = await doVtFetch(
            `${VT_BASE_URL}/analyses/${encodeURIComponent(analysisId)}`,
            { method: 'GET' }
          );
          if (!response.ok) {
            await handleHttpError(response, 'analysis polling');
          }
          return response.json();
        },
        {
          onWait: (_, msg) => onProgress(msg),
          isAborted,
        }
      );

      const attributes = analysisJson?.data?.attributes;
      lastStatus = attributes?.status || 'unknown';

      if (lastStatus === 'completed') {
        const result = buildVirusTotalResult({
          targetUrl: cacheKey,
          analysisId,
          attributes,
          fromCache: false,
        });
        cache.set(cacheKey, result, ONE_HOUR_MS);
        return result;
      }
    }

    return {
      checked: false,
      fromCache: false,
      analysisId,
      guiUrl: extractGuiUrl(analysisId),
      findings: [],
      couldNotCheck: [
        `VirusTotal analysis is still "${lastStatus}" after ${delays.length} checks. View it directly or re-scan shortly.`,
      ],
    };
  } catch (err) {
    return {
      checked: false,
      fromCache: false,
      errorCode: err.code || 'VT_ERROR',
      findings: [],
      couldNotCheck: [err.message || 'VirusTotal check failed.'],
    };
  }
}
