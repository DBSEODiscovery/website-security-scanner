import { useEffect, useRef, useState } from 'react';

const API_BASE = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/+$/, '');

const INITIAL_STEPS = [
  { stepId: 'url_check', label: 'URL check', status: 'waiting', message: 'Waiting' },
  { stepId: 'fetch_site', label: 'Fetch site', status: 'waiting', message: 'Waiting' },
  { stepId: 'ssl_headers', label: 'SSL and headers', status: 'waiting', message: 'Waiting' },
  { stepId: 'code_analysis', label: 'Code analysis', status: 'waiting', message: 'Waiting' },
  { stepId: 'cloaking', label: 'Cloaking', status: 'waiting', message: 'Waiting' },
  { stepId: 'wp_detection', label: 'WordPress detection', status: 'waiting', message: 'Waiting' },
  { stepId: 'vulnerabilities', label: 'Vulnerabilities', status: 'waiting', message: 'Waiting' },
  { stepId: 'virustotal', label: 'VirusTotal', status: 'waiting', message: 'Waiting' },
  { stepId: 'report', label: 'Report', status: 'waiting', message: 'Waiting' },
];

const STATUS_META = {
  waiting: {
    label: 'Waiting',
    badgeClass: 'border-slate-700 bg-slate-800/70 text-slate-400',
    dotClass: 'bg-slate-600',
  },
  running: {
    label: 'Running',
    badgeClass: 'border-sky-500/40 bg-sky-500/15 text-sky-300',
    dotClass: 'bg-sky-400 animate-pulse',
  },
  done: {
    label: 'Done',
    badgeClass: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
    dotClass: 'bg-emerald-400',
  },
  issue: {
    label: 'Issue found',
    badgeClass: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
    dotClass: 'bg-amber-400',
  },
  could_not_check: {
    label: 'Could not check',
    badgeClass: 'border-slate-600 bg-slate-800 text-slate-300',
    dotClass: 'bg-slate-400',
  },
};

const SEVERITY_BADGE = {
  Critical: 'border-rose-500/50 bg-rose-500/20 text-rose-200',
  High: 'border-orange-500/50 bg-orange-500/20 text-orange-200',
  Medium: 'border-amber-500/50 bg-amber-500/20 text-amber-200',
  Low: 'border-sky-500/50 bg-sky-500/20 text-sky-200',
  Info: 'border-slate-600 bg-slate-800 text-slate-300',
};

const CONFIDENCE_BADGE = {
  Confirmed: 'text-emerald-300',
  Possible: 'text-sky-300',
  Suspicious: 'text-amber-300',
};

function parseSsePayload(event) {
  try {
    return JSON.parse(event.data);
  } catch {
    return null;
  }
}

const HARDENING_CATEGORIES = new Set(['SSL', 'Headers']);

function isHardeningFinding(finding) {
  return HARDENING_CATEGORIES.has(finding?.category);
}

function isReviewFinding(finding) {
  return finding?.confidence === 'Possible' && String(finding?.category || '').startsWith('WordPress');
}

function plainLanguageSummary(report, findings) {
  const infection = findings.filter(
    (finding) => !isHardeningFinding(finding) && !(finding?.confidence === 'Possible' && String(finding?.category || '').startsWith('WordPress'))
  );
  const review = findings.filter(
    (finding) => finding?.confidence === 'Possible' && String(finding?.category || '').startsWith('WordPress')
  );
  const hardening = findings.filter((finding) => isHardeningFinding(finding));
  const wp = report?.target?.wordpress;
  const vt = report?.target?.virustotal;
  const parts = [];

  if (wp?.isWordPress && wp.homepageWasWordPress === false && wp.detectedOn) {
    parts.push(`The homepage is not WordPress, but a WordPress site was found at ${wp.detectedOn}.`);
  } else if (wp?.isWordPress) {
    parts.push('This website is running WordPress.');
  } else {
    parts.push('No WordPress install was found on the scanned page or the linked /blog section.');
  }

  if (infection.length > 0) {
    parts.push(
      `${infection.length} possible infection, spam injection, malware, or WordPress security issue(s) need review. These are listed first.`
    );
  } else {
    parts.push('No malware, spam injection, or WordPress vulnerability was found in the public pages, blog feed, and recent posts we checked.');
  }

  if (review.length > 0) {
    parts.push(
      `${review.length} WordPress plugin/theme version(s) could not be confirmed from outside, so those items need a manual version check.`
    );
  }

  if (hardening.length > 0) {
    parts.push(
      `${hardening.length} hardening warning(s) are missing security headers or SSL settings. These are not a virus.`
    );
  }

  if (vt?.checked && vt.stats) {
    parts.push(
      `VirusTotal: ${vt.stats.malicious || 0} engine(s) flagged this URL as malicious.`
    );
  }

  return parts.join(' ');
}

function FindingCard({ finding }) {
  return (
    <article className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
      <div className="flex flex-wrap items-center gap-2">
        <span
          className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
            SEVERITY_BADGE[finding.severity] || SEVERITY_BADGE.Info
          }`}
        >
          {finding.severity}
        </span>
        <span className={`text-xs font-medium ${CONFIDENCE_BADGE[finding.confidence] || 'text-slate-300'}`}>
          {finding.confidence}
        </span>
        <span className="text-xs text-slate-500">· {finding.category}</span>
      </div>

      <h3 className="mt-2 text-base font-semibold text-white">{finding.title}</h3>
      <p className="mt-2 text-sm text-slate-300">{finding.risk}</p>

      <div className="mt-4 rounded-xl border border-slate-800 bg-slate-950/80 p-3 text-xs">
        <p className="font-semibold text-slate-300">Evidence</p>
        {finding.evidence?.url && (
          <p className="mt-1 break-all font-mono text-slate-400">URL: {finding.evidence.url}</p>
        )}
        {finding.evidence?.snippet && (
          <pre className="mt-2 whitespace-pre-wrap break-all font-mono text-slate-200">
            {finding.evidence.snippet}
          </pre>
        )}
        {finding.evidence?.detail && <p className="mt-1.5 text-slate-400">{finding.evidence.detail}</p>}
      </div>

      <div className="mt-4 rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-3 text-xs">
        <p className="font-semibold text-emerald-300">Where to fix</p>
        <p className="mt-1 text-slate-200">
          {finding.fix?.where}
          {!finding.fix?.exactFileKnown && (
            <span className="ml-1 text-slate-400">(exact file path cannot be confirmed from outside)</span>
          )}
        </p>
        {finding.fix?.steps?.length > 0 && (
          <ol className="mt-2 list-decimal space-y-1 pl-5 text-slate-300">
            {finding.fix.steps.map((stepText, idx) => (
              <li key={idx}>{stepText}</li>
            ))}
          </ol>
        )}
        {finding.fix?.fixedVersion && (
          <p className="mt-1.5 font-medium text-emerald-200">Fixed version: {finding.fix.fixedVersion}</p>
        )}
        {finding.fix?.verify && (
          <p className="mt-2 text-slate-400">
            <strong className="text-slate-200">Verify:</strong> {finding.fix.verify}
          </p>
        )}
      </div>
    </article>
  );
}

function ComponentList({ title, items }) {
  if (!items?.length) {
    return (
      <p className="text-xs text-slate-400">
        {title}: none detected from public HTML.
      </p>
    );
  }

  return (
    <div>
      <p className="text-xs font-semibold uppercase tracking-wide text-slate-400">{title}</p>
      <ul className="mt-2 space-y-1.5">
        {items.map((item) => (
          <li
            key={item.slug}
            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs"
          >
            <span className="font-mono text-slate-200">{item.slug}</span>
            <span className="text-slate-400">
              {item.version
                ? `${item.version}${item.versionSource ? ` · ${item.versionSource}` : ''}`
                : 'Version unknown'}
            </span>
          </li>
        ))}
      </ul>
    </div>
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
        message:
          'Lost connection to the scanner server (or rate limit reached). Wait a moment and try again.',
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

  const counts = report?.summary?.counts || {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Info: 0,
  };
  const wordpress = report?.target?.wordpress;
  const virustotal = report?.target?.virustotal;
  const vtStats = virustotal?.stats;
  const infectionFindings = findings.filter(
    (finding) => !isHardeningFinding(finding) && !isReviewFinding(finding)
  );
  const reviewFindings = findings.filter((finding) => isReviewFinding(finding));
  const hardeningFindings = findings.filter((finding) => isHardeningFinding(finding));

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <main className="mx-auto max-w-4xl px-4 py-10 sm:py-14">
        <header className="mb-8">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
              Passive scanner
            </span>
            {serverState === 'ready' && (
              <span className="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
                Scanner online
              </span>
            )}
            {serverState === 'waking' && (
              <span className="inline-flex items-center gap-2 rounded-full border border-amber-500/30 bg-amber-500/10 px-3 py-1 text-xs font-medium text-amber-300">
                Server is waking up...
              </span>
            )}
            {serverState === 'offline' && (
              <span className="inline-flex items-center gap-2 rounded-full border border-rose-500/30 bg-rose-500/10 px-3 py-1 text-xs font-medium text-rose-300">
                Server unreachable
              </span>
            )}
          </div>
          <h1 className="mt-4 text-3xl font-bold tracking-tight text-white sm:text-4xl">
            Website Security Scanner
          </h1>
          <p className="mt-2 text-sm text-slate-400 sm:text-base">
            Passive external checks with live progress. WordPress advisories, SSL/headers,
            reputation, and a downloadable report. No brute force and no exploitation.
          </p>
        </header>

        <section className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 shadow-xl sm:p-6">
          <form onSubmit={handleSubmit} className="flex flex-col gap-3 sm:flex-row">
            <label htmlFor="url-input" className="sr-only">
              Website URL
            </label>
            <input
              id="url-input"
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com"
              className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-4 py-3 text-sm text-white placeholder-slate-500 focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/30"
              autoComplete="off"
              spellCheck={false}
              required
            />
            <button
              type="submit"
              disabled={scanning || !url.trim()}
              className="rounded-xl bg-emerald-500 px-6 py-3 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {scanning ? 'Scanning...' : 'Scan website'}
            </button>
          </form>

          {error && (
            <div className="mt-5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-sm">
              <p className="font-semibold text-rose-300">Scan stopped ({error.code})</p>
              <p className="mt-1 text-slate-200">{error.message}</p>
            </div>
          )}
        </section>

        {(scanning || report || error) && (
          <section className="mt-6 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 sm:p-6">
            <h2 className="text-lg font-semibold text-white">Live Scan Progress</h2>
            <ol className="mt-4 space-y-2.5">
              {steps.map((step) => {
                const meta = STATUS_META[step.status] || STATUS_META.waiting;
                return (
                  <li
                    key={step.stepId}
                    className="flex flex-col gap-1.5 rounded-xl border border-slate-800/80 bg-slate-950/60 px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="flex items-start gap-3">
                      <span className={`mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full ${meta.dotClass}`} />
                      <div>
                        <p className="text-sm font-medium text-slate-100">{step.label}</p>
                        {step.message && (
                          <p className="mt-0.5 break-all text-xs text-slate-400">{step.message}</p>
                        )}
                      </div>
                    </div>
                    <span
                      className={`inline-flex w-fit shrink-0 items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${meta.badgeClass}`}
                    >
                      {meta.label}
                    </span>
                  </li>
                );
              })}
            </ol>
          </section>
        )}

        {report && (
          <section className="mt-6 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 sm:p-6">
            <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
              <div>
                <h2 className="text-xl font-bold text-white">{report.summary.overallLabel}</h2>
                <p className="mt-1 break-all text-xs text-slate-400">
                  Target: {report.target.finalUrl} · Duration: {report.durationMs} ms
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => startScan(url || report.target.inputUrl)}
                  className="rounded-xl border border-slate-700 bg-slate-800 px-4 py-2 text-xs font-semibold text-white transition hover:bg-slate-700"
                >
                  Scan again
                </button>
                <button
                  type="button"
                  onClick={handleDownloadJson}
                  className="rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400"
                >
                  Download report (JSON)
                </button>
              </div>
            </div>

            <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-5">
              {['Critical', 'High', 'Medium', 'Low', 'Info'].map((sev) => (
                <div
                  key={sev}
                  className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 text-center"
                >
                  <p className="text-xs text-slate-400">{sev}</p>
                  <p className="mt-1 text-2xl font-bold text-white">{counts[sev] || 0}</p>
                </div>
              ))}
            </div>

            <p className="mt-4 rounded-xl border border-sky-500/20 bg-sky-500/5 p-3 text-sm text-slate-200">
              {plainLanguageSummary(report, findings)}
            </p>
            <p className="mt-3 rounded-xl border border-slate-800 bg-slate-950/60 p-3 text-xs text-slate-400">
              {report.summary.disclaimer}
            </p>
          </section>
        )}

        {report && wordpress?.isWordPress && (
          <section className="mt-6 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 sm:p-6">
            <h2 className="text-lg font-semibold text-white">WordPress inventory</h2>
            <p className="mt-1 text-sm text-slate-400">
              Detected from public HTML, plugin readme files, and theme stylesheets.
              {wordpress.detectedOn ? ` Checked page: ${wordpress.detectedOn}.` : ''}
            </p>
            <div className="mt-4 rounded-xl border border-slate-800 bg-slate-950/70 p-4 text-sm">
              <p className="text-slate-200">
                Core:{' '}
                <span className="font-medium text-white">
                  {wordpress.coreVersion || 'Version hidden/unknown'}
                </span>
                {wordpress.coreVersionSource ? (
                  <span className="text-slate-400"> · {wordpress.coreVersionSource}</span>
                ) : null}
              </p>
            </div>
            <div className="mt-4 grid gap-4 sm:grid-cols-2">
              <ComponentList title="Plugins" items={wordpress.plugins} />
              <ComponentList title="Themes" items={wordpress.themes} />
            </div>
          </section>
        )}

        {report && virustotal && (
          <section className="mt-6 rounded-2xl border border-slate-800 bg-slate-900/70 p-5 sm:p-6">
            <h2 className="text-lg font-semibold text-white">VirusTotal reputation</h2>
            {virustotal.checked && vtStats ? (
              <>
                <p className="mt-1 text-sm text-slate-400">
                  {virustotal.fromCache ? 'Loaded from the 1-hour cache. ' : ''}
                  Engine results for the scanned URL.
                </p>
                <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
                  {[
                    ['Malicious', vtStats.malicious],
                    ['Suspicious', vtStats.suspicious],
                    ['Harmless', vtStats.harmless],
                    ['Undetected', vtStats.undetected],
                  ].map(([label, value]) => (
                    <div
                      key={label}
                      className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 text-center"
                    >
                      <p className="text-xs text-slate-400">{label}</p>
                      <p className="mt-1 text-2xl font-bold text-white">{value || 0}</p>
                    </div>
                  ))}
                </div>
                {virustotal.guiUrl && (
                  <p className="mt-3 break-all text-xs text-slate-400">
                    Full vendor report:{' '}
                    <a
                      href={virustotal.guiUrl}
                      target="_blank"
                      rel="noreferrer"
                      className="text-emerald-300 underline"
                    >
                      {virustotal.guiUrl}
                    </a>
                  </p>
                )}
              </>
            ) : (
              <p className="mt-2 text-sm text-slate-300">
                {(virustotal.couldNotCheck || []).join(' ') ||
                  'VirusTotal could not complete this check.'}
              </p>
            )}
          </section>
        )}

        {report && findings.length === 0 && (
          <section className="mt-6 rounded-2xl border border-emerald-500/20 bg-emerald-500/5 p-5">
            <h2 className="text-lg font-semibold text-white">No findings in the checks we ran</h2>
            <p className="mt-2 text-sm text-slate-300">
              This does not mean the website is 100% safe. External passive scans cannot inspect
              private admin areas, databases, or server-side source files.
            </p>
          </section>
        )}

        {infectionFindings.length > 0 && (
          <section className="mt-6 space-y-4">
            <h2 className="text-lg font-semibold text-white">
              Possible infection or security issues ({infectionFindings.length})
            </h2>
            <p className="text-sm text-slate-400">
              Malware, spam injection, cloaking, reputation flags, and WordPress vulnerabilities appear here.
            </p>
            {infectionFindings.map((finding) => (
              <FindingCard key={finding.id} finding={finding} />
            ))}
          </section>
        )}

        {reviewFindings.length > 0 && (
          <section className="mt-6 space-y-4">
            <h2 className="text-lg font-semibold text-white">
              Needs a version check ({reviewFindings.length})
            </h2>
            <p className="text-sm text-slate-400">
              These WordPress plugins or themes were found, but their versions are hidden. They are not confirmed infections.
            </p>
            {reviewFindings.map((finding) => (
              <FindingCard key={finding.id} finding={finding} />
            ))}
          </section>
        )}

        {hardeningFindings.length > 0 && (
          <section className="mt-6 space-y-4">
            <h2 className="text-lg font-semibold text-white">
              Hardening warnings ({hardeningFindings.length})
            </h2>
            <p className="text-sm text-slate-400">
              Missing security headers and SSL settings. These are not a virus, but they should still be fixed.
            </p>
            {hardeningFindings.map((finding) => (
              <FindingCard key={finding.id} finding={finding} />
            ))}
          </section>
        )}
      </main>
    </div>
  );
}
