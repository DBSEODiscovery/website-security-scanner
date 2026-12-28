export const SCAN_STEPS = [
  { id: 'url_check', label: 'URL check' },
  { id: 'fetch_site', label: 'Fetch site' },
  { id: 'ssl_headers', label: 'SSL and headers' },
  { id: 'code_analysis', label: 'Code analysis' },
  { id: 'cloaking', label: 'Cloaking' },
  { id: 'wp_detection', label: 'WordPress detection' },
  { id: 'vulnerabilities', label: 'Vulnerabilities' },
  { id: 'virustotal', label: 'VirusTotal' },
  { id: 'report', label: 'Report' },
];

export const STEP_STATUS = {
  WAITING: 'waiting',
  RUNNING: 'running',
  DONE: 'done',
  ISSUE: 'issue',
  COULD_NOT_CHECK: 'could_not_check',
};
