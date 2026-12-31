import { useEffect, useRef, useState } from 'react';

const API_BASE = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/+$/, '');

const INITIAL_STEPS = [
  { stepId: 'url_check', label: 'Checking the website address', status: 'waiting', message: 'Waiting' },
  { stepId: 'fetch_site', label: 'Opening the website', status: 'waiting', message: 'Waiting' },
  { stepId: 'ssl_headers', label: 'Checking SSL and security settings', status: 'waiting', message: 'Waiting' },
  { stepId: 'code_analysis', label: 'Looking for malware and spam', status: 'waiting', message: 'Waiting' },
  { stepId: 'cloaking', label: 'Comparing visitor and Google views', status: 'waiting', message: 'Waiting' },
  { stepId: 'wp_detection', label: 'Checking for WordPress', status: 'waiting', message: 'Waiting' },
  { stepId: 'vulnerabilities', label: 'Checking WordPress software', status: 'waiting', message: 'Waiting' },
  { stepId: 'virustotal', label: 'Checking website reputation', status: 'waiting', message: 'Waiting' },
  { stepId: 'report', label: 'Preparing the report', status: 'waiting', message: 'Waiting' },
];

const HARDENING_CATEGORIES = new Set(['SSL', 'Headers']);

function parseSsePayload(event) {
  try {
    return JSON.parse(event.data);
  } catch {
    return null;
  }
}

function isHardeningFinding(finding) {
  return HARDENING_CATEGORIES.has(finding?.category);
}

function isReviewFinding(finding) {
  return finding?.confidence === 'Possible' && String(finding?.category || '').startsWith('WordPress');
}

const MALWARE_RULE_IDS = new Set([
  'crypto-miner-code',
  'crypto-miner-domain',
  'obfuscated-js-eval-atob',
  'obfuscated-js-function-atob',
  'obfuscated-js-dean-edwards-packer',
  'obfuscated-js-eval-unescape',
  'obfuscated-js-fromcharcode-chain',
]);

const SPAM_RULE_IDS = new Set([
  'visible-spam-injection',
  'wordpress-feed-spam',
  'hidden-spam-links',
  'cloaking-spam-content',
]);

function isMalwareFinding(finding) {
  if (MALWARE_RULE_IDS.has(finding?.ruleId)) return true;
  if (finding?.ruleId === 'hidden-iframe') {
    const evidenceText = `${finding.evidence?.snippet || ''} ${finding.evidence?.detail || ''}`;
    return /https?:\/\//i.test(evidenceText);
  }
  if (finding?.ruleId === 'virustotal-malicious') {
    return finding.confidence === 'Confirmed';
  }
  return false;
}

function isSpamFinding(finding) {
  return SPAM_RULE_IDS.has(finding?.ruleId);
}

function getHeaderValue(value) {
  return value && String(value).trim() ? String(value).trim() : 'Unknown';
}

function getRiskMeter({ malwareCount, spamCount, vtMalicious, reviewCount, hardeningCount, findings }) {
  if (malwareCount > 0 || vtMalicious >= 2) {
    return { label: 'Critical Security Risk', percent: 100, tone: 'bad' };
  }
  if (vtMalicious === 1 || spamCount > 0 || reviewCount > 0 || findings.some((finding) => finding.severity === 'Medium')) {
    return { label: 'Medium', percent: 52, tone: 'warn' };
  }
  if (hardeningCount > 0) {
    return { label: 'Low', percent: 28, tone: 'warn' };
  }
  return { label: 'Minimal', percent: 8, tone: 'good' };
}

function statusTone(status) {
  if (status === 'done') return 'text-emerald-700';
  if (status === 'issue') return 'text-amber-700';
  if (status === 'running') return 'text-sky-700';
  if (status === 'could_not_check') return 'text-slate-500';
  return 'text-slate-400';
}

function statusLabel(status) {
  if (status === 'done') return 'Done';
  if (status === 'issue') return 'Needs attention';
  if (status === 'running') return 'Checking';
  if (status === 'could_not_check') return 'Could not check';
  return 'Waiting';
}

function FindingCard({ finding }) {
  return (
    <details className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
      <summary className="cursor-pointer list-none">
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded-full bg-slate-100 px-3 py-1 text-sm font-semibold text-slate-700">
            {finding.severity}
          </span>
          <span className="text-sm text-slate-500">{finding.category}</span>
        </div>
        <h3 className="mt-3 text-xl font-semibold text-slate-900">{finding.title}</h3>
        <p className="mt-2 text-base leading-7 text-slate-600">{finding.risk}</p>
        <p className="mt-3 text-sm font-medium text-[#1d4e89]">More Details</p>
      </summary>

      <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50 p-4 text-base">
        <p className="font-semibold text-slate-800">What we found</p>
        {finding.evidence?.url && (
          <p className="mt-2 break-all text-slate-600">Page: {finding.evidence.url}</p>
        )}
        {finding.evidence?.snippet && (
          <pre className="mt-2 whitespace-pre-wrap break-all rounded-md bg-white p-3 text-sm text-slate-700">
            {finding.evidence.snippet}
          </pre>
        )}
        {finding.evidence?.detail && <p className="mt-2 text-slate-600">{finding.evidence.detail}</p>}
      </div>

      <div className="mt-4 rounded-lg border border-amber-200 bg-amber-50 p-4 text-base">
        <p className="font-semibold text-amber-950">How to fix this</p>
        <p className="mt-2 text-slate-700">
          {finding.fix?.where}
          {!finding.fix?.exactFileKnown && (
            <span className="text-slate-500"> The exact file cannot be confirmed from outside the website.</span>
          )}
        </p>
        {finding.fix?.steps?.length > 0 && (
          <ol className="mt-3 list-decimal space-y-2 pl-5 text-slate-700">
            {finding.fix.steps.map((stepText, idx) => (
              <li key={idx}>{stepText}</li>
            ))}
          </ol>
        )}
        {finding.fix?.fixedVersion && (
          <p className="mt-2 font-medium text-amber-900">Fixed version: {finding.fix.fixedVersion}</p>
        )}
        {finding.fix?.verify && <p className="mt-2 text-slate-600">Check again: {finding.fix.verify}</p>}
      </div>
    </details>
  );
}

function ResultCard({ title, status, detail, tone }) {
  const tones = {
    good: 'border-emerald-200 bg-emerald-50 text-emerald-800',
    warn: 'border-amber-200 bg-amber-50 text-amber-800',
    bad: 'border-rose-200 bg-rose-50 text-rose-800',
    info: 'border-slate-200 bg-white text-slate-700',
  };

  return (
    <article className={`rounded-xl border p-5 shadow-sm ${tones[tone] || tones.info}`}>
      <h3 className="text-lg font-semibold">{title}</h3>
      <p className="mt-2 text-base font-medium">{status}</p>
      <p className="mt-2 text-base leading-7 opacity-90">{detail}</p>
    </article>
  );
}

export default function App() {
  const [url, setUrl] = useState('');
  const [serverState, setServerState] = useState('checking');
  const [scanning, setScanning] = useState(false);
  const [steps, setSteps] = useState(INITIAL_STEPS);
  const [findings, setFindings] = useState([]);
  const [report, setReport] = useState(null);
  const [error, setError] = useState(null);
  const sourceRef = useRef(null);
  const resultsRef = useRef(null);

  function closeStream() {
    if (sourceRef.current) {
      sourceRef.current.close();
      sourceRef.current = null;
    }
  }

  useEffect(() => {
    let active = true;
    const wakeTimer = setTimeout(() => {
      if (active) setServerState('waking');
    }, 2000);

    fetch(`${API_BASE}/api/health`)
      .then((res) => {
        if (!active) return;
        clearTimeout(wakeTimer);
        setServerState(res.ok ? 'ready' : 'offline');
      })
      .catch(() => {
        if (!active) return;
        clearTimeout(wakeTimer);
        setServerState('offline');
      });

    return () => {
      active = false;
      clearTimeout(wakeTimer);
      closeStream();
    };
  }, []);

  useEffect(() => {
    if (report && resultsRef.current) {
      resultsRef.current.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }, [report]);

  function startScan(targetUrl) {
    const trimmed = targetUrl.trim();
    if (!trimmed) return;

    closeStream();
    setScanning(true);
    setError(null);
    setReport(null);
    setFindings([]);
    setSteps(INITIAL_STEPS);

    const streamUrl = `${API_BASE}/api/scan/stream?url=${encodeURIComponent(trimmed)}`;
    const es = new EventSource(streamUrl);
    sourceRef.current = es;

    let completedCleanly = false;

    es.addEventListener('step', (event) => {
      const payload = parseSsePayload(event);
      if (!payload?.stepId) return;
      setSteps((prev) =>
        prev.map((step) =>
          step.stepId === payload.stepId
            ? { ...step, status: payload.status, message: payload.message || '' }
            : step
        )
      );
    });

    es.addEventListener('finding', (event) => {
      const payload = parseSsePayload(event);
      if (payload?.finding) {
        setFindings((prev) => [...prev, payload.finding]);
      }
    });

    es.addEventListener('report', (event) => {
      const payload = parseSsePayload(event);
      if (payload?.report) {
        setReport(payload.report);
        setFindings(payload.report.findings || []);
      }
    });

    es.addEventListener('scan_error', (event) => {
      const payload = parseSsePayload(event) || {};
      completedCleanly = true;
      setError({
        code: payload?.code || 'SCAN_ERROR',
        message: payload?.message || 'Scan could not complete.',
      });
      setScanning(false);
      closeStream();
    });

    es.addEventListener('done', () => {
      completedCleanly = true;
      setScanning(false);
      closeStream();
    });

    es.onerror = () => {
      if (completedCleanly) return;
      setError({
        code: 'STREAM_ERROR',
        message: 'The scanner lost connection. Please wait a moment and try again.',
      });
      setScanning(false);
      closeStream();
    };
  }

  function handleSubmit(event) {
    event.preventDefault();
    startScan(url);
  }

  function handleDownloadJson() {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement('a');
    const safeHost = (report.target?.hostname || 'scan').replace(/[^a-z0-9.-]/gi, '_');
    link.href = objectUrl;
    link.download = `security-report-${safeHost}.json`;
    link.click();
    URL.revokeObjectURL(objectUrl);
  }

  const wordpress = report?.target?.wordpress;
  const virustotal = report?.target?.virustotal;
  const vtStats = virustotal?.stats;
  const malwareFindings = findings.filter((finding) => isMalwareFinding(finding));
  const spamFindings = findings.filter((finding) => isSpamFinding(finding));
  const reviewFindings = findings.filter((finding) => isReviewFinding(finding));
  const hardeningFindings = findings.filter((finding) => isHardeningFinding(finding));
  const otherFindings = findings.filter(
    (finding) =>
      !isMalwareFinding(finding) &&
      !isSpamFinding(finding) &&
      !isReviewFinding(finding) &&
      !isHardeningFinding(finding)
  );
  const vtMalicious = Number(vtStats?.malicious || 0);
  const completedSteps = steps.filter((step) => step.status !== 'waiting' && step.status !== 'running').length;
  const progressPercent = Math.round((completedSteps / steps.length) * 100);
  const currentStep = steps.find((step) => step.status === 'running') || steps.find((step) => step.status === 'waiting');

  let overallTone = 'good';
  let overallTitle = 'No Malware Found';
  let overallText = 'No malware was found in the public checks we ran.';

  if (malwareFindings.length > 0 || vtMalicious >= 2) {
    overallTone = 'bad';
    overallTitle = 'Warning: Malware Detected';
    overallText = 'Infected with malware. Immediate action is required.';
  } else if (
    spamFindings.length > 0 ||
    vtMalicious === 1 ||
    reviewFindings.length > 0 ||
    hardeningFindings.length > 0 ||
    otherFindings.length > 0
  ) {
    overallTone = 'warn';
    overallTitle = 'No Malware Found';
    overallText = spamFindings.length > 0
      ? 'No malware was found, but spam injection or other warnings still need attention.'
      : 'No malware was found, but some security settings or software versions still need attention.';
  }

  const riskMeter = getRiskMeter({
    malwareCount: malwareFindings.length,
    spamCount: spamFindings.length,
    vtMalicious,
    reviewCount: reviewFindings.length,
    hardeningCount: hardeningFindings.length,
    findings,
  });
  const redirectTarget =
    report?.target?.finalUrl && report.target.finalUrl !== report.target.normalizedUrl
      ? report.target.finalUrl
      : report?.target?.redirects?.[0]?.to || report?.target?.finalUrl || '';
  const siteIp = report?.target?.resolvedIps?.[0] || 'Unknown';
  const siteCms = wordpress?.isWordPress ? 'WordPress' : 'Unknown';
  const siteServer = getHeaderValue(report?.target?.server);
  const sitePoweredBy = getHeaderValue(report?.target?.poweredBy);
  const malwareStatus =
    malwareFindings.length > 0
      ? `${malwareFindings.length} malware issue(s) found`
      : spamFindings.length > 0
        ? 'No malware found, spam warning found'
        : 'No malware found';
  const reputationStatus = !virustotal
    ? 'Not checked yet'
    : virustotal.checked
      ? vtMalicious > 0
        ? `${vtMalicious} security engine(s) flagged this site`
        : 'No blacklist or malware flags'
      : 'Could not check reputation';
  const softwareStatus = wordpress?.isWordPress
    ? reviewFindings.length > 0
      ? 'WordPress found, versions need a check'
      : 'WordPress found'
    : 'No WordPress install found';
  const settingsStatus =
    hardeningFindings.length > 0
      ? `${hardeningFindings.length} security setting(s) missing`
      : 'Security settings look complete';

  return (
    <div className="min-h-screen bg-[#f4f7fb] text-slate-800">
      <header className="border-b border-[#16324a] bg-[#1b3a4b] text-white">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-4">
          <a href="#scanner" className="text-xl font-bold tracking-tight">
            Website Security Scanner
          </a>
          <nav className="flex flex-wrap items-center gap-5 text-base">
            <a href="#scanner" className="hover:text-orange-200">
              Scan
            </a>
            <a href="#how-it-works" className="hover:text-orange-200">
              How it works
            </a>
            <a href="#about" className="hover:text-orange-200">
              About
            </a>
          </nav>
        </div>
      </header>

      <main>
        <section id="scanner" className="bg-white">
          <div className="mx-auto max-w-4xl px-4 py-12 text-center sm:py-16">
            <p className="text-base font-semibold uppercase tracking-wide text-[#c05621]">Free website checker</p>
            <h1 className="mt-3 text-4xl font-bold tracking-tight text-slate-900 sm:text-5xl">
              Free website malware and security checker
            </h1>
            <p className="mx-auto mt-4 max-w-3xl text-lg leading-8 text-slate-600">
              Enter a website address and this scanner will check the public pages for malware, spam,
              WordPress issues, SSL problems, and website reputation.
            </p>

            <form onSubmit={handleSubmit} className="mx-auto mt-8 flex max-w-3xl flex-col gap-3 sm:flex-row">
              <label htmlFor="url-input" className="sr-only">
                Website URL
              </label>
              <input
                id="url-input"
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="example.com"
                className="flex-1 rounded-lg border border-slate-300 bg-white px-4 py-4 text-lg text-slate-900 placeholder-slate-400 focus:border-[#e36a2c] focus:outline-none focus:ring-2 focus:ring-[#e36a2c]/20"
                autoComplete="off"
                spellCheck={false}
                required
              />
              <button
                type="submit"
                disabled={scanning || !url.trim()}
                className="rounded-lg bg-[#e36a2c] px-8 py-4 text-lg font-semibold text-white transition hover:bg-[#c4531d] disabled:cursor-not-allowed disabled:opacity-50"
              >
                {scanning ? 'Scanning...' : 'Scan Website'}
              </button>
            </form>

            <p className="mx-auto mt-4 max-w-3xl text-base leading-7 text-slate-500">
              This is a free public scan. It can only see what a normal visitor can see, so a clean
              result does not mean a website is 100% safe.
            </p>
            {serverState === 'waking' && (
              <p className="mt-3 text-base text-amber-700">The scanner is waking up. This can take a few seconds.</p>
            )}
            {serverState === 'offline' && (
              <p className="mt-3 text-base text-rose-700">The scanner is currently offline. Please try again shortly.</p>
            )}

            {error && (
              <div className="mx-auto mt-6 max-w-3xl rounded-lg border border-rose-200 bg-rose-50 p-4 text-left text-base text-rose-800">
                <p className="font-semibold">The scan could not finish</p>
                <p className="mt-1">{error.message}</p>
              </div>
            )}
          </div>
        </section>

        {(scanning || report) && (
          <section className="mx-auto max-w-5xl px-4 py-8">
            {scanning && (
              <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
                <h2 className="text-2xl font-bold text-slate-900">Scanning your website</h2>
                <p className="mt-2 text-lg text-slate-600">
                  {currentStep ? currentStep.label : 'Finishing the scan'}...
                </p>
                <div className="mt-4 h-3 overflow-hidden rounded-full bg-slate-200">
                  <div className="h-full rounded-full bg-[#e36a2c] transition-all" style={{ width: `${progressPercent}%` }} />
                </div>
                <ol className="mt-5 grid gap-2 sm:grid-cols-2">
                  {steps.map((step) => (
                    <li key={step.stepId} className="flex items-center justify-between rounded-lg bg-slate-50 px-4 py-3 text-base">
                      <span>{step.label}</span>
                      <span className={`font-medium ${statusTone(step.status)}`}>{statusLabel(step.status)}</span>
                    </li>
                  ))}
                </ol>
              </div>
            )}

            {report && (
              <div ref={resultsRef} className="space-y-6">
                <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
                  <p className="break-all text-lg font-semibold text-slate-800">{report.target.finalUrl}</p>

                  <div
                    className={`mt-5 flex items-start gap-4 rounded-lg border p-4 ${
                      overallTone === 'bad'
                        ? 'border-rose-200 bg-rose-50'
                        : overallTone === 'warn'
                          ? 'border-amber-200 bg-amber-50'
                          : 'border-emerald-200 bg-emerald-50'
                    }`}
                  >
                    <div
                      className={`mt-1 flex h-10 w-10 shrink-0 items-center justify-center rounded-full text-xl font-bold text-white ${
                        overallTone === 'bad' ? 'bg-rose-600' : overallTone === 'warn' ? 'bg-amber-500' : 'bg-emerald-600'
                      }`}
                    >
                      {overallTone === 'good' ? '✓' : '!'}
                    </div>
                    <div>
                      <h2 className="text-2xl font-bold text-slate-900">{overallTitle}</h2>
                      <p className="mt-1 text-base text-slate-700">{overallText}</p>
                      <p className="mt-2 text-base font-medium text-slate-700">
                        {vtMalicious >= 2 ? 'Site is blacklisted' : 'Site is not blacklisted'}
                      </p>
                    </div>
                  </div>

                  <div className="mt-5 grid gap-4 rounded-lg border border-slate-200 bg-slate-50 p-4 text-base md:grid-cols-2">
                    <p>
                      <span className="font-semibold text-slate-900">Redirects to:</span>{' '}
                      <span className="break-all text-slate-700">{redirectTarget || 'No redirect'}</span>
                    </p>
                    <p>
                      <span className="font-semibold text-slate-900">IP address:</span>{' '}
                      <span className="text-slate-700">{siteIp}</span>
                    </p>
                    <p>
                      <span className="font-semibold text-slate-900">CMS:</span>{' '}
                      <span className="text-slate-700">{siteCms}</span>
                    </p>
                    <p>
                      <span className="font-semibold text-slate-900">Running on:</span>{' '}
                      <span className="text-slate-700">{siteServer}</span>
                    </p>
                    <p>
                      <span className="font-semibold text-slate-900">Powered by:</span>{' '}
                      <span className="text-slate-700">{sitePoweredBy}</span>
                    </p>
                    <p>
                      <span className="font-semibold text-slate-900">Hosting:</span>{' '}
                      <span className="text-slate-700">Unknown</span>
                    </p>
                  </div>

                  <div className="mt-6">
                    <div className="h-3 overflow-hidden rounded-full bg-slate-200">
                      <div
                        className={`h-full ${
                          riskMeter.tone === 'bad' ? 'bg-rose-600' : riskMeter.tone === 'warn' ? 'bg-amber-500' : 'bg-emerald-600'
                        }`}
                        style={{ width: `${riskMeter.percent}%` }}
                      />
                    </div>
                    <div className="mt-2 flex justify-between text-sm text-slate-500">
                      <span>Minimal</span>
                      <span>Low</span>
                      <span>Medium</span>
                      <span>High</span>
                      <span>Critical Security Risk</span>
                    </div>
                    <p className="mt-2 text-base font-semibold text-slate-800">Current risk: {riskMeter.label}</p>
                  </div>

                  {malwareFindings.length > 0 && (
                    <div className="mt-6 rounded-lg border border-rose-200 bg-white p-4">
                      <h3 className="text-xl font-bold text-rose-700">Malware Found</h3>
                      <ul className="mt-3 space-y-3">
                        {malwareFindings.map((finding) => (
                          <li key={finding.id} className="border-l-4 border-rose-500 pl-4">
                            <p className="break-all text-base font-medium text-slate-900">
                              {finding.evidence?.url || report.target.finalUrl}
                            </p>
                            <p className="mt-1 text-base text-slate-700">{finding.title}</p>
                            {finding.evidence?.snippet && (
                              <p className="mt-1 text-sm leading-6 text-slate-600">{finding.evidence.snippet}</p>
                            )}
                          </li>
                        ))}
                      </ul>
                      <p className="mt-4 text-base leading-7 text-slate-700">
                        This website needs immediate attention. Malware or infected code was found
                        on a public page. Review the details below and clean the affected content.
                      </p>
                    </div>
                  )}

                  {spamFindings.length > 0 && (
                    <div className="mt-6 rounded-lg border border-amber-200 bg-amber-50 p-4">
                      <h3 className="text-xl font-bold text-amber-800">Spam injection found</h3>
                      <p className="mt-2 text-base text-slate-700">
                        This is a warning, not a confirmed malware infection.
                      </p>
                      <ul className="mt-3 space-y-3">
                        {spamFindings.map((finding) => (
                          <li key={finding.id} className="border-l-4 border-amber-500 pl-4">
                            <p className="break-all text-base font-medium text-slate-900">
                              {finding.evidence?.url || report.target.finalUrl}
                            </p>
                            <p className="mt-1 text-base text-slate-700">{finding.title}</p>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  <div className="mt-5 flex flex-wrap gap-3">
                    <button
                      type="button"
                      onClick={() => startScan(url || report.target.inputUrl)}
                      className="rounded-lg bg-[#e36a2c] px-5 py-3 text-base font-semibold text-white hover:bg-[#c4531d]"
                    >
                      Scan again
                    </button>
                    <button
                      type="button"
                      onClick={handleDownloadJson}
                      className="rounded-lg border border-slate-300 bg-white px-5 py-3 text-base font-semibold text-slate-800 hover:bg-slate-50"
                    >
                      Download full report
                    </button>
                  </div>
                </div>

                <div className="grid gap-4 md:grid-cols-2">
                  <ResultCard
                    title="Malware and spam"
                    status={malwareStatus}
                    detail="Checks public pages, blog posts, and the WordPress feed for malware signs and injected spam."
                    tone={malwareFindings.length > 0 ? 'bad' : spamFindings.length > 0 ? 'warn' : 'good'}
                  />
                  <ResultCard
                    title="Website reputation"
                    status={reputationStatus}
                    detail="Uses VirusTotal to see whether security companies have flagged this website."
                    tone={!virustotal?.checked ? 'info' : vtMalicious > 0 ? 'bad' : 'good'}
                  />
                  <ResultCard
                    title="Website software"
                    status={softwareStatus}
                    detail={
                      wordpress?.isWordPress
                        ? `WordPress was checked${wordpress.detectedOn ? ` at ${wordpress.detectedOn}` : ''}.`
                        : 'No WordPress site was found on the homepage or common blog paths.'
                    }
                    tone={wordpress?.isWordPress && reviewFindings.length > 0 ? 'warn' : 'info'}
                  />
                  <ResultCard
                    title="Security settings"
                    status={settingsStatus}
                    detail="Missing security headers are not a virus, but they should still be fixed."
                    tone={hardeningFindings.length > 0 ? 'warn' : 'good'}
                  />
                </div>

                {wordpress?.isWordPress && (
                  <section className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
                    <h2 className="text-2xl font-bold text-slate-900">WordPress details</h2>
                    <p className="mt-2 text-base text-slate-600">
                      Core version: {wordpress.coreVersion || 'Hidden or unknown'}
                      {wordpress.detectedOn ? ` · Checked page: ${wordpress.detectedOn}` : ''}
                    </p>
                    <div className="mt-4 grid gap-4 md:grid-cols-2">
                      <div>
                        <h3 className="text-lg font-semibold">Plugins</h3>
                        <ul className="mt-2 space-y-2">
                          {(wordpress.plugins || []).map((item) => (
                            <li key={item.slug} className="flex justify-between rounded-lg bg-slate-50 px-4 py-3 text-base">
                              <span>{item.slug}</span>
                              <span className="text-slate-500">{item.version || 'Version unknown'}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                      <div>
                        <h3 className="text-lg font-semibold">Themes</h3>
                        <ul className="mt-2 space-y-2">
                          {(wordpress.themes || []).map((item) => (
                            <li key={item.slug} className="flex justify-between rounded-lg bg-slate-50 px-4 py-3 text-base">
                              <span>{item.slug}</span>
                              <span className="text-slate-500">{item.version || 'Version unknown'}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  </section>
                )}

                {virustotal?.checked && virustotal.guiUrl && (
                  <p className="text-base text-slate-600">
                    Full reputation report:{' '}
                    <a href={virustotal.guiUrl} target="_blank" rel="noreferrer" className="font-medium text-[#1d4e89] underline">
                      Open VirusTotal
                    </a>
                  </p>
                )}

                {malwareFindings.length > 0 && (
                  <section className="space-y-4">
                    <h2 className="text-2xl font-bold text-slate-900">Malware that needs attention</h2>
                    <p className="text-base text-slate-600">These findings match malware or infected-code checks.</p>
                    {malwareFindings.map((finding) => (
                      <FindingCard key={finding.id} finding={finding} />
                    ))}
                  </section>
                )}

                {spamFindings.length > 0 && (
                  <section className="space-y-4">
                    <h2 className="text-2xl font-bold text-slate-900">Spam warnings</h2>
                    <p className="text-base text-slate-600">
                      Spam injection is a warning. It is not labeled as malware unless malware code is also found.
                    </p>
                    {spamFindings.map((finding) => (
                      <FindingCard key={finding.id} finding={finding} />
                    ))}
                  </section>
                )}

                {otherFindings.length > 0 && (
                  <section className="space-y-4">
                    <h2 className="text-2xl font-bold text-slate-900">Other security warnings</h2>
                    <p className="text-base text-slate-600">These items need review. They are not confirmed malware.</p>
                    {otherFindings.map((finding) => (
                      <FindingCard key={finding.id} finding={finding} />
                    ))}
                  </section>
                )}

                {reviewFindings.length > 0 && (
                  <section className="space-y-4">
                    <h2 className="text-2xl font-bold text-slate-900">Software that needs a version check</h2>
                    <p className="text-base text-slate-600">
                      These plugins or themes were found, but their versions are hidden. This is not proof of a virus.
                    </p>
                    {reviewFindings.map((finding) => (
                      <FindingCard key={finding.id} finding={finding} />
                    ))}
                  </section>
                )}

                {hardeningFindings.length > 0 && (
                  <section className="space-y-4">
                    <h2 className="text-2xl font-bold text-slate-900">Security setting warnings</h2>
                    <p className="text-base text-slate-600">These are missing protections. They are not a virus.</p>
                    {hardeningFindings.map((finding) => (
                      <FindingCard key={finding.id} finding={finding} />
                    ))}
                  </section>
                )}

                <p className="rounded-xl border border-slate-200 bg-white p-5 text-base leading-7 text-slate-600">
                  {report.summary.disclaimer}
                </p>
              </div>
            )}
          </section>
        )}

        <section id="how-it-works" className="bg-white">
          <div className="mx-auto max-w-6xl px-4 py-14">
            <h2 className="text-center text-3xl font-bold text-slate-900">How this scanner checks a website</h2>
            <div className="mt-8 grid gap-5 md:grid-cols-2">
              <article className="rounded-xl border border-slate-200 p-6">
                <h3 className="text-xl font-semibold text-slate-900">Scan for malware and spam</h3>
                <p className="mt-2 text-base leading-7 text-slate-600">
                  The scanner reads public pages, blog posts, and feeds to find malware signs and injected spam.
                </p>
              </article>
              <article className="rounded-xl border border-slate-200 p-6">
                <h3 className="text-xl font-semibold text-slate-900">Check website reputation</h3>
                <p className="mt-2 text-base leading-7 text-slate-600">
                  VirusTotal is used to see whether security companies have flagged the website as unsafe.
                </p>
              </article>
              <article className="rounded-xl border border-slate-200 p-6">
                <h3 className="text-xl font-semibold text-slate-900">Find WordPress issues</h3>
                <p className="mt-2 text-base leading-7 text-slate-600">
                  If the site uses WordPress, including a blog in a folder such as /blog, the scanner checks public software details.
                </p>
              </article>
              <article className="rounded-xl border border-slate-200 p-6">
                <h3 className="text-xl font-semibold text-slate-900">Review security settings</h3>
                <p className="mt-2 text-base leading-7 text-slate-600">
                  SSL and security headers are checked so missing protections are easy to see and fix.
                </p>
              </article>
            </div>
          </div>
        </section>

        <section id="about" className="mx-auto max-w-4xl px-4 py-14">
          <h2 className="text-3xl font-bold text-slate-900">About this website security checker</h2>
          <p className="mt-4 text-lg leading-8 text-slate-600">
            This free scanner visits a website the same way a normal visitor would. It looks for public
            signs of malware, spam injection, WordPress problems, SSL issues, and reputation warnings.
          </p>
          <p className="mt-4 text-lg leading-8 text-slate-600">
            A remote scan cannot open private admin pages, databases, or server files. If the result is
            clean, it means no issues were found in the checks that ran. It does not guarantee that a
            website is completely safe.
          </p>
        </section>
      </main>

      <footer className="border-t border-slate-200 bg-white">
        <div className="mx-auto max-w-6xl px-4 py-6 text-base text-slate-600">
          <p>Website Security Scanner · Free public malware and security check</p>
          <p className="mt-2 font-semibold text-[#1b3a4b]">Developed by seoDiscovery pvt. ltd.</p>
        </div>
      </footer>
    </div>
  );
}
