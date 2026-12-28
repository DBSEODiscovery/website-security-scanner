import crypto from 'node:crypto';

export const SEVERITY_ORDER = {
  Critical: 0,
  High: 1,
  Medium: 2,
  Low: 3,
  Info: 4,
};

const VALID_SEVERITIES = new Set(['Critical', 'High', 'Medium', 'Low', 'Info']);
const VALID_CONFIDENCES = new Set(['Confirmed', 'Possible', 'Suspicious']);

/**
 * Truncate untrusted snippet text cleanly without injecting or transforming HTML.
 */
export function truncateSnippet(text, maxLength = 280) {
  if (typeof text !== 'string') return '';
  const cleaned = text.replace(/\s+/g, ' ').trim();
  if (cleaned.length <= maxLength) return cleaned;
  return `${cleaned.slice(0, maxLength - 3)}...`;
}

/**
 * Build a standardized finding object with evidence and "Where to fix".
 */
export function createFinding({
  ruleId,
  title,
  severity,
  confidence,
  category,
  evidence = {},
  risk,
  fix = {},
}) {
  if (!VALID_SEVERITIES.has(severity)) {
    throw new Error(`Invalid severity: ${severity}`);
  }
  if (!VALID_CONFIDENCES.has(confidence)) {
    throw new Error(`Invalid confidence: ${confidence}`);
  }

  return {
    id: `${ruleId || 'finding'}-${crypto.randomUUID().slice(0, 8)}`,
    ruleId: ruleId || 'generic',
    title,
    severity,
    confidence,
    category,
    evidence: {
      url: evidence.url || '',
      snippet: truncateSnippet(evidence.snippet || ''),
      detail: evidence.detail || '',
    },
    risk,
    fix: {
      where: fix.where || 'Server configuration / Website files',
      exactFileKnown: Boolean(fix.exactFileKnown),
      steps: Array.isArray(fix.steps) ? fix.steps : [],
      fixedVersion: fix.fixedVersion || null,
      verify: fix.verify || 'Run this scan again after applying the fix.',
    },
  };
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const sevDiff = (SEVERITY_ORDER[a.severity] ?? 99) - (SEVERITY_ORDER[b.severity] ?? 99);
    if (sevDiff !== 0) return sevDiff;
    return a.title.localeCompare(b.title);
  });
}

export function summarizeFindings(findings, stepResults = []) {
  const counts = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Info: 0,
  };

  for (const finding of findings) {
    if (Object.hasOwn(counts, finding.severity)) {
      counts[finding.severity] += 1;
    }
  }

  const actionableCount = counts.Critical + counts.High + counts.Medium + counts.Low;
  const incompleteSteps = stepResults.filter((s) => s.status === 'could_not_check').length;

  let overallStatus;
  let overallLabel;
  if (counts.Critical > 0 || counts.High > 0) {
    overallStatus = 'issues_high';
    overallLabel = 'Issues found requiring attention';
  } else if (counts.Medium > 0 || counts.Low > 0) {
    overallStatus = 'issues_low';
    overallLabel = 'Some warnings or hardening opportunities found';
  } else if (incompleteSteps > 0) {
    overallStatus = 'clean_partial';
    overallLabel = 'No issues found in the checks we ran (some checks could not run)';
  } else {
    overallStatus = 'clean';
    overallLabel = 'No issues found in the checks we ran';
  }

  return {
    overallStatus,
    overallLabel,
    counts,
    totalFindings: findings.length,
    actionableCount,
    incompleteChecks: incompleteSteps,
    disclaimer:
      'This is an external passive scan. It cannot inspect server-side source files, databases, or private admin areas. A clean result means no issues were found in the checks we ran — never that a website is 100% safe.',
  };
}
