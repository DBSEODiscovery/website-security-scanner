import { safeFetch } from '../security/safeFetch.js';
import { validateUrlWithDns, ValidationError } from '../security/urlValidator.js';
import { BROWSER_USER_AGENT, checkCloaking } from './cloakingCheck.js';
import { analyzeCode } from './codeAnalysis.js';
import { checkExposures } from './exposureCheck.js';
import { sortFindings, summarizeFindings } from './findings.js';
import { SCAN_STEPS, STEP_STATUS } from './scanSteps.js';
import { analyzeSslAndHeaders, inspectTlsCertificate } from './sslAndHeaders.js';
import { checkVirusTotal } from './virusTotal.js';
import { discoverRelatedWordPressPage } from './relatedPages.js';
import { scanWordPressPublicContent } from './wordpressContent.js';
import { detectWordPress } from './wpDetector.js';
import { checkWpScanSecondary } from './wpScanClient.js';
import { checkWordPressVulnerabilities } from './wpVulnerability.js';

function isTlsVerificationError(err) {
  const code = String(err?.details?.code || err?.code || '');
  const msg = String(err?.message || '');
  const combined = `${code} ${msg}`;
  return /CERT_HAS_EXPIRED|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_VERIFY_LEAF_SIGNATURE|ERR_TLS_CERT_ALTNAME_INVALID|CERT_NOT_YET_VALID|CERT_REVOKED|certificate/i.test(
    combined
  );
}

/**
 * Run the full passive security scan pipeline and emit real step/finding/report events.
 *
 * Dependencies (validateFn, fetchFn, inspectTlsFn) are injectable for unit/integration
 * testing against local fixtures only — never exposed via HTTP parameters.
 */
export async function runScan(rawUrl, options = {}) {
  const {
    emit = () => {},
    isAborted = () => false,
    validateFn = validateUrlWithDns,
    fetchFn = safeFetch,
    inspectTlsFn = inspectTlsCertificate,
    detectWpFn = detectWordPress,
    checkWpVulnsFn = checkWordPressVulnerabilities,
    checkWpScanFn = checkWpScanSecondary,
    checkVtFn = checkVirusTotal,
    vtApiKey = '',
    wpScanApiToken = '',
    wpScanDailyLimit = 25,
    requestTimeoutMs = 10_000,
    maxResponseBytes = 2 * 1024 * 1024,
    maxRedirects = 5,
  } = options;

  const startedAt = new Date().toISOString();
  const startedMs = Date.now();
  const allFindings = [];
  let vtSummary = null;
  const browserFetch = (url, opts = {}) =>
    fetchFn(url, {
      ...opts,
      headers: {
        'User-Agent': BROWSER_USER_AGENT,
        ...(opts.headers || {}),
      },
    });
  const stepMap = new Map(
    SCAN_STEPS.map((s) => [
      s.id,
      { stepId: s.id, label: s.label, status: STEP_STATUS.WAITING, message: '' },
    ])
  );

  const emitStep = (stepId, status, message = '', meta = null) => {
    const entry = stepMap.get(stepId);
    if (!entry) return;
    entry.status = status;
    entry.message = message;
    if (meta) entry.meta = meta;
    emit('step', {
      stepId,
      label: entry.label,
      status,
      message,
      meta: meta || undefined,
    });
  };

  const recordFindings = (items) => {
    for (const finding of items) {
      allFindings.push(finding);
      emit('finding', { finding });
    }
  };

  // Send initial Waiting state for all steps so the UI immediately reflects backend truth
  for (const step of SCAN_STEPS) {
    emitStep(step.id, STEP_STATUS.WAITING, 'Waiting');
  }

  // Step 1: URL check (syntax + SSRF + DNS)
  emitStep('url_check', STEP_STATUS.RUNNING, 'Validating URL and checking DNS safety...');
  let target;
  try {
    target = await validateFn(rawUrl);
    emitStep(
      'url_check',
      STEP_STATUS.DONE,
      `Allowed: ${target.hostname}:${target.port} (${target.addresses.map((a) => a.address).join(', ')})`,
      { url: target.href, ips: target.addresses.map((a) => a.address) }
    );
  } catch (err) {
    const reason =
      err instanceof ValidationError ? `${err.code}: ${err.message}` : err.message || 'Invalid URL.';
    emitStep('url_check', STEP_STATUS.COULD_NOT_CHECK, reason);
    emit('scan_error', {
      code: err instanceof ValidationError ? err.code : 'INVALID_URL',
      message: err.message || 'URL validation failed.',
    });
    return null;
  }

  if (isAborted()) return null;

  // Step 2: Fetch site (browser User-Agent)
  emitStep('fetch_site', STEP_STATUS.RUNNING, `Fetching ${target.href}...`);
  let browserRes = null;
  let fetchError = null;
  try {
    browserRes = await fetchFn(target.href, {
      timeoutMs: requestTimeoutMs,
      maxBytes: maxResponseBytes,
      maxRedirects,
      truncateOnLimit: true,
      headers: {
        'User-Agent': BROWSER_USER_AGENT,
      },
    });
    const truncNote = browserRes.truncated ? ' (body truncated at size limit)' : '';
    const redirNote =
      browserRes.redirects.length > 0 ? `, ${browserRes.redirects.length} redirect(s)` : '';
    emitStep(
      'fetch_site',
      STEP_STATUS.DONE,
      `HTTP ${browserRes.status} (${Math.round(browserRes.bodyBytes / 1024)} KB, ${browserRes.timingMs} ms${redirNote})${truncNote}`,
      {
        status: browserRes.status,
        finalUrl: browserRes.url,
        redirects: browserRes.redirects.length,
        timingMs: browserRes.timingMs,
        truncated: browserRes.truncated,
      }
    );
  } catch (err) {
    fetchError = err;
    emitStep('fetch_site', STEP_STATUS.COULD_NOT_CHECK, err.message || 'Failed to fetch site.');
  }

  if (isAborted()) return null;

  // Step 3: SSL and headers
  emitStep('ssl_headers', STEP_STATUS.RUNNING, 'Checking HTTPS, SSL certificate, and security headers...');
  const finalUrl = browserRes?.url || target.href;
  let tlsInfo = null;
  if (finalUrl.startsWith('https://')) {
    try {
      tlsInfo = await inspectTlsFn(finalUrl, { timeoutMs: Math.min(requestTimeoutMs, 8_000) });
    } catch (err) {
      tlsInfo = { checked: false, reason: err.message || 'TLS inspection failed.' };
    }
  }

  if (browserRes) {
    const sslResult = analyzeSslAndHeaders({
      initialUrl: target.href,
      finalUrl,
      headers: browserRes.headers,
      tlsInfo,
    });
    recordFindings(sslResult.findings);
    const hasActionable = sslResult.findings.some((f) => f.severity !== 'Info');
    if (sslResult.couldNotCheck.length > 0 && sslResult.findings.length === 0) {
      emitStep('ssl_headers', STEP_STATUS.COULD_NOT_CHECK, sslResult.couldNotCheck.join(' '));
    } else if (hasActionable) {
      const certNote =
        tlsInfo?.checked && typeof tlsInfo.daysUntilExpiry === 'number'
          ? `Cert valid for ${tlsInfo.daysUntilExpiry} day(s). `
          : '';
      const partialNote =
        sslResult.couldNotCheck.length > 0 ? ` (${sslResult.couldNotCheck.join(' ')})` : '';
      emitStep(
        'ssl_headers',
        STEP_STATUS.ISSUE,
        `${certNote}${sslResult.findings.length} SSL/header finding(s).${partialNote}`,
        { tls: tlsInfo }
      );
    } else {
      const certNote =
        tlsInfo?.checked && typeof tlsInfo.daysUntilExpiry === 'number'
          ? `SSL valid (${tlsInfo.daysUntilExpiry} days remaining). `
          : '';
      emitStep('ssl_headers', STEP_STATUS.DONE, `${certNote}Checked SSL and security headers.`, {
        tls: tlsInfo,
      });
    }
  } else if (finalUrl.startsWith('https://') && tlsInfo?.checked && isTlsVerificationError(fetchError)) {
    // Still report the real TLS problem even though the main fetch failed verification!
    const sslOnly = analyzeSslAndHeaders({
      initialUrl: target.href,
      finalUrl,
      headers: {},
      tlsInfo,
    }).findings.filter((f) => f.category === 'SSL');
    recordFindings(sslOnly);
    emitStep(
      'ssl_headers',
      sslOnly.length > 0 ? STEP_STATUS.ISSUE : STEP_STATUS.COULD_NOT_CHECK,
      sslOnly.length > 0
        ? `TLS problem detected (${tlsInfo.authorizationError || 'expired/invalid certificate'}). Headers could not be read.`
        : 'Site could not be fetched; security headers could not be checked.',
      { tls: tlsInfo }
    );
  } else {
    emitStep(
      'ssl_headers',
      STEP_STATUS.COULD_NOT_CHECK,
      fetchError?.message || 'Site could not be fetched; SSL and headers could not be checked.'
    );
  }

  if (isAborted()) return null;

  // Step 4: Code analysis (+ passive exposure checks for debug.log & directory listing)
  if (!browserRes) {
    emitStep(
      'code_analysis',
      STEP_STATUS.COULD_NOT_CHECK,
      'Skipped because the page HTML could not be fetched.'
    );
  } else {
    emitStep(
      'code_analysis',
      STEP_STATUS.RUNNING,
      'Inspecting HTML, inline/external scripts, redirects, and common exposed paths...'
    );
    const contentType = String(browserRes.headers?.['content-type'] || '').toLowerCase();
    const looksHtml =
      !contentType ||
      contentType.includes('text/html') ||
      contentType.includes('application/xhtml+xml');

    const codeResult = looksHtml
      ? await analyzeCode({
          html: browserRes.body,
          finalUrl,
          redirects: browserRes.redirects,
          fetchFn: browserFetch,
        })
      : {
          findings: [],
          couldNotCheck: [`Response Content-Type is "${contentType}", not HTML.`],
          stats: null,
        };

    if (isAborted()) return null;

    emitStep(
      'code_analysis',
      STEP_STATUS.RUNNING,
      'Checking for exposed debug.log and open directory listings...'
    );
    const exposureResult = await checkExposures(finalUrl, { fetchFn: browserFetch });

    const combinedFindings = [...codeResult.findings, ...exposureResult.findings];
    const combinedErrors = [...codeResult.couldNotCheck, ...exposureResult.couldNotCheck];
    recordFindings(combinedFindings);

    if (combinedFindings.length > 0) {
      const partial = combinedErrors.length > 0 ? ` (${combinedErrors.length} sub-check(s) could not run)` : '';
      emitStep(
        'code_analysis',
        STEP_STATUS.ISSUE,
        `${combinedFindings.length} finding(s) from code and exposure checks.${partial}`,
        { stats: codeResult.stats, exposurePaths: exposureResult.checkedPaths }
      );
    } else if (combinedErrors.length > 0) {
      emitStep(
        'code_analysis',
        STEP_STATUS.COULD_NOT_CHECK,
        combinedErrors.slice(0, 2).join(' '),
        { stats: codeResult.stats, exposurePaths: exposureResult.checkedPaths }
      );
    } else {
      emitStep(
        'code_analysis',
        STEP_STATUS.DONE,
        'No suspicious patterns, exposed debug.log, or directory listings found in checked paths.',
        { stats: codeResult.stats, exposurePaths: exposureResult.checkedPaths }
      );
    }
  }

  if (isAborted()) return null;

  // Step 5: Cloaking check (Browser vs Googlebot)
  if (!browserRes) {
    emitStep(
      'cloaking',
      STEP_STATUS.COULD_NOT_CHECK,
      'Skipped because the normal browser page could not be fetched.'
    );
  } else {
    emitStep('cloaking', STEP_STATUS.RUNNING, 'Comparing normal browser view with Googlebot view...');
    const cloakResult = await checkCloaking(finalUrl, browserRes, { fetchFn: browserFetch });
    recordFindings(cloakResult.findings);

    if (cloakResult.findings.length > 0) {
      emitStep(
        'cloaking',
        STEP_STATUS.ISSUE,
        `${cloakResult.findings.length} suspicious cloaking indicator(s) found.`,
        { comparison: cloakResult.comparison }
      );
    } else if (cloakResult.couldNotCheck.length > 0) {
      emitStep(
        'cloaking',
        STEP_STATUS.COULD_NOT_CHECK,
        cloakResult.couldNotCheck.join(' '),
        { comparison: cloakResult.comparison }
      );
    } else {
      const simPct = cloakResult.comparison
        ? `${Math.round(cloakResult.comparison.textSimilarity * 100)}% text similarity`
        : 'views match';
      emitStep(
        'cloaking',
        STEP_STATUS.DONE,
        `Browser and Googlebot views look consistent (${simPct}).`,
        { comparison: cloakResult.comparison }
      );
    }
  }

  if (isAborted()) return null;

  // Step 6: WordPress detection
  let wpInfo = null;
  if (!browserRes) {
    emitStep(
      'wp_detection',
      STEP_STATUS.COULD_NOT_CHECK,
      'Skipped because the page HTML could not be fetched.'
    );
    emitStep(
      'vulnerabilities',
      STEP_STATUS.COULD_NOT_CHECK,
      'Skipped because WordPress detection could not run.'
    );
  } else {
    emitStep(
      'wp_detection',
      STEP_STATUS.RUNNING,
      'Checking for WordPress fingerprints, plugins, themes, and versions...'
    );
    wpInfo = await detectWpFn({
      html: browserRes.body,
      headers: browserRes.headers,
      finalUrl,
      fetchFn: browserFetch,
    });

    if (!wpInfo.isWordPress) {
      emitStep(
        'wp_detection',
        STEP_STATUS.RUNNING,
        'Homepage is not WordPress. Checking linked sections such as /blog/...'
      );
      const related = await discoverRelatedWordPressPage({
        html: browserRes.body,
        finalUrl,
        fetchFn: browserFetch,
      });
      wpInfo.relatedPagesChecked = related?.checked || [];
      if (related?.url && related.html) {
        const relatedInfo = await detectWpFn({
          html: related.html,
          headers: related.headers,
          finalUrl: related.url,
          fetchFn: browserFetch,
        });
        wpInfo = {
          ...relatedInfo,
          homepageWasWordPress: false,
          detectedOn: related.url,
          relatedPagesChecked: related.checked,
        };
        const relatedCode = await analyzeCode({
          html: related.html,
          finalUrl: related.url,
          redirects: [],
          fetchFn: browserFetch,
        });
        recordFindings(relatedCode.findings);
        if (relatedCode.findings.length > 0) {
          emitStep(
            'code_analysis',
            STEP_STATUS.ISSUE,
            `${relatedCode.findings.length} suspicious pattern(s) on the WordPress section ${related.url}.`,
            { relatedUrl: related.url }
          );
        }
      }
    } else {
      wpInfo = { ...wpInfo, homepageWasWordPress: true, detectedOn: finalUrl, relatedPagesChecked: [] };
    }

    if (wpInfo.isWordPress) {
      const coreLabel = wpInfo.coreVersion
        ? `Core ${wpInfo.coreVersion} (${wpInfo.coreVersionSource})`
        : 'Core version unknown';
      const pluginCount = wpInfo.plugins.length;
      const themeCount = wpInfo.themes.length;
      const partialNote = wpInfo.truncatedPlugins > 0
        ? ` (checked first ${pluginCount}, ${wpInfo.truncatedPlugins} more skipped)`
        : '';
      const locationNote = wpInfo.detectedOn && wpInfo.homepageWasWordPress === false
        ? ` Found on ${wpInfo.detectedOn} (the homepage itself is not WordPress).`
        : '';
      emitStep(
        'wp_detection',
        STEP_STATUS.DONE,
        `WordPress detected — ${coreLabel}, ${pluginCount} plugin(s), ${themeCount} theme(s)${partialNote}.${locationNote}`,
        {
          isWordPress: true,
          coreVersion: wpInfo.coreVersion,
          coreVersionSource: wpInfo.coreVersionSource,
          plugins: wpInfo.plugins,
          themes: wpInfo.themes,
          signals: wpInfo.signals,
        }
      );

      if (isAborted()) return null;

      // Step 7: WPVulnerability lookup
      emitStep(
        'vulnerabilities',
        STEP_STATUS.RUNNING,
        'Querying WPVulnerability API (24h cached) and matching installed versions...'
      );
      const vulnResult = await checkWpVulnsFn(wpInfo);
      recordFindings(vulnResult.findings);

      let wpScanNote = '';
      const wpScanErrors = [];
      if (wpScanApiToken) {
        emitStep(
          'vulnerabilities',
          STEP_STATUS.RUNNING,
          'Checking optional WPScan secondary database for additional advisories...'
        );
        const wpScanResult = await checkWpScanFn(wpInfo, {
          apiToken: wpScanApiToken,
          dailyLimit: wpScanDailyLimit,
          existingFindings: [...allFindings],
        });
        recordFindings(wpScanResult.findings || []);
        wpScanErrors.push(...(wpScanResult.couldNotCheck || []));
        if ((wpScanResult.findings || []).length > 0) {
          wpScanNote = ` WPScan added ${wpScanResult.findings.length} extra finding(s).`;
        }
      }

      emitStep(
        'code_analysis',
        STEP_STATUS.RUNNING,
        `Checking the WordPress feed and recent posts on ${wpInfo.wordpressBase || wpInfo.detectedOn}...`
      );
      const wpContent = await scanWordPressPublicContent({
        wordpressBase: wpInfo.wordpressBase || wpInfo.detectedOn,
        fetchFn: browserFetch,
      });
      recordFindings(wpContent.findings);
      if (wpInfo.wordpressBase) {
        try {
          const origin = new URL(finalUrl).origin;
          if (wpInfo.wordpressBase.replace(/\/$/, '') !== origin) {
            const wpExposure = await checkExposures(`${wpInfo.wordpressBase}/`, { fetchFn: browserFetch });
            recordFindings(wpExposure.findings);
          }
        } catch {
          // Keep the main scan going if the WordPress base URL is odd.
        }
      }
      if (wpContent.findings.length > 0) {
        emitStep(
          'code_analysis',
          STEP_STATUS.ISSUE,
          `${wpContent.findings.length} suspicious pattern(s) in the WordPress feed or recent posts.`,
          { checkedUrls: wpContent.checkedUrls }
        );
      }

      const wpFindingsCount =
        vulnResult.findings.length +
        allFindings.filter((f) => String(f.ruleId || '').startsWith('wpscan-')).length;
      const allErrors = [
        ...(wpInfo.couldNotCheck || []),
        ...(vulnResult.couldNotCheck || []),
        ...wpScanErrors,
      ];
      const cacheNote =
        vulnResult.stats?.cacheHits > 0
          ? ` (${vulnResult.stats.cacheHits} cached)`
          : '';
      const omitNote =
        vulnResult.stats?.omittedVulnsCount > 0
          ? ` Showing highest-severity findings (${vulnResult.stats.omittedVulnsCount} older/lower advisories omitted).`
          : '';
      const notInDbNote =
        vulnResult.stats?.notInDatabase?.length > 0
          ? ` ${vulnResult.stats.notInDatabase.length} custom/premium slug(s) not listed on WordPress.org.`
          : '';

      if (wpFindingsCount > 0) {
        const errNote = allErrors.length > 0 ? ` (${allErrors.length} check(s) could not run)` : '';
        emitStep(
          'vulnerabilities',
          STEP_STATUS.ISSUE,
          `${wpFindingsCount} WordPress finding(s)${cacheNote}.${errNote}${omitNote}${notInDbNote}${wpScanNote}`,
          { stats: vulnResult.stats }
        );
      } else if (allErrors.length > 0) {
        emitStep(
          'vulnerabilities',
          STEP_STATUS.COULD_NOT_CHECK,
          `${allErrors.slice(0, 2).join(' ')}${notInDbNote}`,
          { stats: vulnResult.stats }
        );
      } else {
        emitStep(
          'vulnerabilities',
          STEP_STATUS.DONE,
          `No matching vulnerabilities found in checked WordPress components${cacheNote}.${notInDbNote}`,
          { stats: vulnResult.stats }
        );
      }
    } else {
      emitStep(
        'wp_detection',
        STEP_STATUS.DONE,
        wpInfo.relatedPagesChecked?.length
          ? `No WordPress signatures on the homepage. Also checked: ${wpInfo.relatedPagesChecked.join(', ')}.`
          : 'No WordPress signatures detected on this page.',
        { isWordPress: false, relatedPagesChecked: wpInfo.relatedPagesChecked || [] }
      );
      emitStep(
        'vulnerabilities',
        STEP_STATUS.DONE,
        'Not applicable (WordPress not detected).',
        { skippedReason: 'not_wordpress' }
      );
    }
  }

  if (isAborted()) return null;

  // Step 8: VirusTotal API v3 (queue, cache, 429 handling)
  emitStep('virustotal', STEP_STATUS.RUNNING, 'Checking URL reputation with VirusTotal...');
  const vtTargetUrl = browserRes?.url || target.href;
  const vtResult = await checkVtFn(vtTargetUrl, {
    apiKey: vtApiKey,
    timeoutMs: requestTimeoutMs,
    isAborted,
    onProgress: (message) => emitStep('virustotal', STEP_STATUS.RUNNING, message),
  });
  vtSummary = {
    checked: Boolean(vtResult?.checked),
    fromCache: Boolean(vtResult?.fromCache),
    guiUrl: vtResult?.guiUrl || null,
    analysisId: vtResult?.analysisId || null,
    date: vtResult?.date || null,
    stats: vtResult?.stats || null,
    couldNotCheck: vtResult?.couldNotCheck || [],
    errorCode: vtResult?.errorCode || null,
  };
  recordFindings(vtResult?.findings || []);

  if (vtResult?.checked) {
    const stats = vtResult.stats || {};
    const cacheNote = vtResult.fromCache ? ' (cached)' : '';
    const summaryText = `VirusTotal${cacheNote}: ${stats.malicious || 0} malicious, ${stats.suspicious || 0} suspicious, ${stats.harmless || 0} harmless, ${stats.undetected || 0} undetected.`;
    emitStep(
      'virustotal',
      (vtResult.findings || []).length > 0 ? STEP_STATUS.ISSUE : STEP_STATUS.DONE,
      summaryText,
      { virustotal: vtSummary }
    );
  } else {
    emitStep(
      'virustotal',
      STEP_STATUS.COULD_NOT_CHECK,
      (vtResult?.couldNotCheck || ['VirusTotal check could not run.']).slice(0, 2).join(' '),
      { virustotal: vtSummary }
    );
  }

  if (isAborted()) return null;

  // Step 9: Report
  emitStep('report', STEP_STATUS.RUNNING, 'Compiling final report...');
  const sortedFindings = sortFindings(allFindings);
  const stepResults = SCAN_STEPS.map((s) => stepMap.get(s.id));
  const summary = summarizeFindings(sortedFindings, stepResults);

  const report = {
    version: '1.0.0',
    target: {
      inputUrl: rawUrl,
      normalizedUrl: target.href,
      finalUrl,
      hostname: target.hostname,
      port: target.port,
      resolvedIps: target.addresses.map((a) => a.address),
      redirects: browserRes?.redirects || [],
      server: typeof browserRes?.headers?.server === 'string' ? browserRes.headers.server : '',
      poweredBy: typeof browserRes?.headers?.['x-powered-by'] === 'string' ? browserRes.headers['x-powered-by'] : '',
      tls: tlsInfo,
      wordpress: wpInfo,
      virustotal: vtSummary,
    },
    scannedAt: startedAt,
    durationMs: Date.now() - startedMs,
    summary,
    steps: stepResults.map((s) =>
      s.stepId === 'report'
        ? { ...s, status: STEP_STATUS.DONE, message: 'Report generated.' }
        : s
    ),
    findings: sortedFindings,
  };

  emitStep('report', STEP_STATUS.DONE, `Report ready (${sortedFindings.length} finding(s)).`);
  emit('report', { report });
  return report;
}
