import * as cheerio from 'cheerio';

const SAFE_SLUG_REGEX = /^[a-z0-9][a-z0-9_-]{0,99}$/i;
const VERSION_REGEX = /^\d+(?:\.\d+){1,4}(?:-[a-zA-Z0-9.]+)?$/;
const CORE_REST_NAMESPACES = new Set([
  'oembed/1.0',
  'wp/v2',
  'wp-site-health/v1',
  'wp-block-editor/v1',
  'wp-abilities/v1',
]);
const NAMESPACE_PLUGIN_SLUGS = {
  'contact-form-7/v1': 'contact-form-7',
  'litespeed/v1': 'litespeed-cache',
  'litespeed/v3': 'litespeed-cache',
  'yoast/v1': 'wordpress-seo',
  'wordfence/v1': 'wordfence',
  'wordfence-login-security/v1': 'wordfence',
  'redirection/v1': 'redirection',
  'code-snippets/v1': 'code-snippets',
  'woocommerce/v1': 'woocommerce',
  'jetpack/v4': 'jetpack',
};

function cleanVersion(raw) {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim().replace(/^v/i, '');
  if (!VERSION_REGEX.test(trimmed)) return null;
  return trimmed;
}

/**
 * Parse "Stable tag: X.Y.Z" (preferred) or "Version: X.Y.Z" from a WordPress plugin readme.txt.
 */
export function parsePluginReadmeVersion(text) {
  if (typeof text !== 'string' || !text.trim()) return null;
  const header = text.slice(0, 4000);
  const stableMatch = header.match(/^\s*Stable\s+tag\s*:\s*([^\r\n]+)/im);
  if (stableMatch) {
    const val = stableMatch[1].trim();
    if (val.toLowerCase() !== 'trunk') {
      const parsed = cleanVersion(val);
      if (parsed) return parsed;
    }
  }
  const versionMatch = header.match(/^\s*Version\s*:\s*([^\r\n]+)/im);
  if (versionMatch) {
    return cleanVersion(versionMatch[1]);
  }
  return null;
}

/**
 * Parse "Version: X.Y.Z" from a WordPress theme style.css header block.
 */
export function parseThemeStyleVersion(text) {
  if (typeof text !== 'string' || !text.trim()) return null;
  const header = text.slice(0, 4000);
  const match = header.match(/^\s*\*?\s*Version\s*:\s*([^\r\n*]+)/im);
  return match ? cleanVersion(match[1]) : null;
}

/**
 * Detect WordPress, core version, plugin slugs, and theme slugs purely from HTML & headers.
 */
export function extractWordPressSignals({ html = '', headers = {}, finalUrl = '' }) {
  const signals = [];
  const pluginsMap = new Map(); // slug -> { slug, verHints: Set }
  const themesMap = new Map(); // slug -> { slug, verHints: Set }
  let coreVersion = null;
  let coreVersionSource = null;

  const $ = cheerio.load(html || '');

  // 1. Generator meta tag
  $('meta[name="generator"]').each((_, el) => {
    const content = ($(el).attr('content') || '').trim();
    if (/wordpress/i.test(content)) {
      signals.push(`Generator meta tag: "${content}"`);
      const verMatch = content.match(/wordpress\s+([\d.]+)/i);
      if (verMatch) {
        const parsed = cleanVersion(verMatch[1]);
        if (parsed && !coreVersion) {
          coreVersion = parsed;
          coreVersionSource = 'meta generator tag';
        }
      }
    }
  });

  // 2. REST API Link header or <link rel="https://api.w.org/">
  const linkHeader = String(headers?.link || '');
  if (/wp-json/i.test(linkHeader) || /api\.w\.org/i.test(linkHeader)) {
    signals.push('WordPress REST API Link header detected');
  }
  if ($('link[rel="https://api.w.org/"]').length > 0) {
    signals.push('WordPress REST API <link> tag detected');
  }
  const pingbackHref = $('link[rel="pingback"]').attr('href') || '';
  if (/xmlrpc\.php/i.test(pingbackHref)) {
    signals.push('WordPress xmlrpc.php pingback link detected');
  }

  // 3. Scan asset paths in HTML attributes AND raw HTML (handles inline JSON/CSS/escaped slashes)
  const rawContent = String(html || '');
  const normalizedContent = rawContent.replace(/\\\//g, '/');

  if (normalizedContent.includes('/wp-content/')) {
    signals.push('/wp-content/ path detected');
  }
  if (normalizedContent.includes('/wp-includes/')) {
    signals.push('/wp-includes/ path detected');
  }

  // Plugin slugs from /wp-content/plugins/{slug}/
  const pluginRegex = /\/wp-content\/plugins\/([a-z0-9][a-z0-9_-]{0,99})\/[^"'\s<>)]*?(?:\?ver=([\d.]+))?/gi;
  let match;
  while ((match = pluginRegex.exec(normalizedContent)) !== null) {
    const slug = match[1].toLowerCase();
    if (!SAFE_SLUG_REGEX.test(slug)) continue;
    if (!pluginsMap.has(slug)) {
      pluginsMap.set(slug, { slug, verHints: new Set() });
    }
    const hint = cleanVersion(match[2]);
    if (hint) pluginsMap.get(slug).verHints.add(hint);
  }

  // Theme slugs from /wp-content/themes/{slug}/
  const themeRegex = /\/wp-content\/themes\/([a-z0-9][a-z0-9_-]{0,99})\/[^"'\s<>)]*?(?:\?ver=([\d.]+))?/gi;
  while ((match = themeRegex.exec(normalizedContent)) !== null) {
    const slug = match[1].toLowerCase();
    if (!SAFE_SLUG_REGEX.test(slug)) continue;
    if (!themesMap.has(slug)) {
      themesMap.set(slug, { slug, verHints: new Set() });
    }
    const hint = cleanVersion(match[2]);
    if (hint) themesMap.get(slug).verHints.add(hint);
  }

  // Core version hint from wp-includes asset ?ver= (only if generator tag didn't give one)
  if (!coreVersion) {
    const coreAssetRegex = /\/wp-includes\/(?:css|js)\/[^"'\s<>)]+\?ver=([\d.]+)/gi;
    const coreVerCounts = new Map();
    while ((match = coreAssetRegex.exec(normalizedContent)) !== null) {
      const v = cleanVersion(match[1]);
      if (v) coreVerCounts.set(v, (coreVerCounts.get(v) || 0) + 1);
    }
    // Use the most frequent wp-includes ?ver= value if it looks like a WP core version (e.g. 5.x, 6.x)
    const sortedCoreHints = [...coreVerCounts.entries()].sort((a, b) => b[1] - a[1]);
    if (sortedCoreHints.length > 0 && /^\d+\.\d+(?:\.\d+)?$/.test(sortedCoreHints[0][0])) {
      coreVersion = sortedCoreHints[0][0];
      coreVersionSource = 'wp-includes asset query string (?ver=)';
    }
  }

  // Unique signals
  const uniqueSignals = [...new Set(signals)];
  const isWordPress =
    uniqueSignals.length > 0 || pluginsMap.size > 0 || themesMap.size > 0;

  return {
    isWordPress,
    finalUrl,
    wordpressBase: isWordPress ? detectWordPressBase(normalizedContent, finalUrl) : null,
    signals: uniqueSignals,
    coreVersion,
    coreVersionSource,
    plugins: [...pluginsMap.values()].map((p) => ({
      slug: p.slug,
      verHints: [...p.verHints],
    })),
    themes: [...themesMap.values()].map((t) => ({
      slug: t.slug,
      verHints: [...t.verHints],
    })),
  };
}

/**
 * WordPress is often installed in a subdirectory such as /blog/.
 * Version probes must use that base, not the site origin.
 */
export function detectWordPressBase(content, finalUrl) {
  let origin = '';
  try {
    origin = new URL(finalUrl).origin;
  } catch {
    return '';
  }

  const normalized = String(content || '').replace(/\\\//g, '/');
  const absolute = normalized.match(/https?:\/\/[^"'\\\s<>]+\/wp-(?:content|includes|json)\//i);
  if (absolute) {
    try {
      const parsed = new URL(absolute[0]);
      if (parsed.origin === origin) {
        return parsed.href.replace(/\/wp-(?:content|includes|json)\/$/i, '').replace(/\/$/, '');
      }
    } catch {
      // Fall through to relative matching.
    }
  }

  const relative = normalized.match(/(?:^|["'(=\s])(\/[^"'\\\s<>]*?)\/wp-(?:content|includes|json)\//i);
  if (relative?.[1]) {
    return `${origin}${relative[1].replace(/\/$/, '')}`;
  }
  return origin;
}

/**
 * Full passive WordPress detection including readme.txt / style.css version probes.
 */
export async function detectWordPress({
  html,
  headers,
  finalUrl,
  fetchFn,
  maxPlugins = 10,
  maxThemes = 3,
  timeoutMs = 5_000,
}) {
  const initial = extractWordPressSignals({ html, headers, finalUrl });
  const couldNotCheck = [];

  if (!initial.isWordPress) {
    return {
      isWordPress: false,
      signals: [],
      coreVersion: null,
      coreVersionSource: null,
      plugins: [],
      themes: [],
      couldNotCheck,
      truncatedPlugins: 0,
      truncatedThemes: 0,
    };
  }

  let wordpressBase = initial.wordpressBase;
  try {
    if (!wordpressBase) wordpressBase = new URL(finalUrl).origin;
  } catch {
    return {
      ...initial,
      wordpressBase: null,
      plugins: initial.plugins.map((p) => ({ slug: p.slug, version: null, versionSource: null })),
      themes: initial.themes.map((t) => ({ slug: t.slug, version: null, versionSource: null })),
      couldNotCheck: ['Could not parse origin URL for version checks.'],
      truncatedPlugins: 0,
      truncatedThemes: 0,
    };
  }

  let coreVersion = initial.coreVersion;
  let coreVersionSource = initial.coreVersionSource;

  // Fallback core version check via /readme.html (passive GET)
  if (!coreVersion && fetchFn) {
    try {
      const res = await fetchFn(`${wordpressBase}/readme.html`, {
        timeoutMs,
        maxBytes: 128 * 1024,
        maxRedirects: 2,
        truncateOnLimit: true,
      });
      if (res.status === 200 && res.body) {
        const match = res.body.match(/Version\s+([\d.]+)/i);
        const parsed = match ? cleanVersion(match[1]) : null;
        if (parsed) {
          coreVersion = parsed;
          coreVersionSource = '/readme.html';
        }
      }
    } catch (err) {
      couldNotCheck.push(`WP core readme.html check failed: ${err.message}`);
    }
  }

  const pluginMap = new Map(initial.plugins.map((plugin) => [plugin.slug, plugin]));
  if (fetchFn) {
    try {
      const restRes = await fetchFn(`${wordpressBase}/wp-json/`, {
        timeoutMs,
        maxBytes: 512 * 1024,
        maxRedirects: 2,
        truncateOnLimit: true,
      });
      if (restRes.status === 200 && restRes.body) {
        let parsed = null;
        try {
          parsed = JSON.parse(restRes.body);
        } catch {
          parsed = null;
        }
        for (const ns of parsed?.namespaces || []) {
          if (CORE_REST_NAMESPACES.has(ns)) continue;
          const slug = NAMESPACE_PLUGIN_SLUGS[ns] || String(ns).split('/')[0];
          if (!SAFE_SLUG_REGEX.test(slug) || pluginMap.has(slug)) continue;
          pluginMap.set(slug, { slug, verHints: [] });
        }
      }
    } catch (err) {
      couldNotCheck.push(`WP REST plugin discovery failed: ${err.message}`);
    }
  }

  // Probe plugin readme.txt files (polite cap)
  const pluginsToCheck = [...pluginMap.values()].slice(0, maxPlugins);
  const plugins = [];
  for (const item of pluginsToCheck) {
    let version = null;
    let versionSource = null;

    if (fetchFn) {
      const readmeUrl = `${wordpressBase}/wp-content/plugins/${item.slug}/readme.txt`;
      try {
        const res = await fetchFn(readmeUrl, {
          timeoutMs,
          maxBytes: 64 * 1024,
          maxRedirects: 2,
          truncateOnLimit: true,
        });
        if (res.status === 200 && res.body) {
          const parsed = parsePluginReadmeVersion(res.body);
          if (parsed) {
            version = parsed;
            versionSource = 'readme.txt';
          }
        }
      } catch (err) {
        couldNotCheck.push(`Plugin "${item.slug}" readme.txt: ${err.message}`);
      }
    }

    // Careful fallback: use ?ver= hint ONLY if it is distinct from WordPress coreVersion
    // (WordPress replaces missing plugin versions with the WP core version in ?ver=!).
    if (!version && item.verHints.length > 0) {
      const candidate = item.verHints.find((v) => v !== coreVersion);
      if (candidate) {
        version = candidate;
        versionSource = 'asset ?ver= query (verify manually)';
      }
    }

    plugins.push({ slug: item.slug, version, versionSource });
  }

  // Probe theme style.css files (polite cap)
  const themesToCheck = initial.themes.slice(0, maxThemes);
  const themes = [];
  for (const item of themesToCheck) {
    let version = null;
    let versionSource = null;

    if (fetchFn) {
      const styleUrl = `${wordpressBase}/wp-content/themes/${item.slug}/style.css`;
      try {
        const res = await fetchFn(styleUrl, {
          timeoutMs,
          maxBytes: 64 * 1024,
          maxRedirects: 2,
          truncateOnLimit: true,
        });
        if (res.status === 200 && res.body) {
          const parsed = parseThemeStyleVersion(res.body);
          if (parsed) {
            version = parsed;
            versionSource = 'style.css';
          }
        }
      } catch (err) {
        couldNotCheck.push(`Theme "${item.slug}" style.css: ${err.message}`);
      }
    }

    if (!version && item.verHints.length > 0) {
      const candidate = item.verHints.find((v) => v !== coreVersion);
      if (candidate) {
        version = candidate;
        versionSource = 'asset ?ver= query (verify manually)';
      }
    }

    themes.push({ slug: item.slug, version, versionSource });
  }

  return {
    isWordPress: true,
    wordpressBase,
    signals: initial.signals,
    coreVersion,
    coreVersionSource,
    plugins,
    themes,
    couldNotCheck,
    truncatedPlugins: Math.max(0, pluginMap.size - pluginsToCheck.length),
    truncatedThemes: Math.max(0, initial.themes.length - themesToCheck.length),
  };
}
