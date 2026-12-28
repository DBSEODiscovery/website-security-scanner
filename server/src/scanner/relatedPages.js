import * as cheerio from 'cheerio';
import { extractWordPressSignals } from './wpDetector.js';

const FALLBACK_PATHS = ['/blog/', '/blogs/', '/news/', '/wordpress/', '/wp/'];

function normalizePath(pathname) {
  const cleaned = String(pathname || '/').replace(/\/+$/, '');
  return cleaned || '/';
}

/**
 * Same-site pages that often hide a separate WordPress install, such as /blog/.
 * Post URLs are collapsed to their first path segment so we do not crawl the whole site.
 */
export function collectSameSiteCandidates(html, finalUrl) {
  let page;
  try {
    page = new URL(finalUrl);
  } catch {
    return [];
  }

  const found = new Map();
  const addUrl = (rawUrl) => {
    try {
      const resolved = new URL(rawUrl, page.origin);
      if (resolved.origin !== page.origin) return;
      if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return;
      const path = normalizePath(resolved.pathname);
      if (path === normalizePath(page.pathname)) return;
      found.set(path, `${resolved.origin}${path === '/' ? '/' : `${path}/`}`);
    } catch {
      // Ignore malformed links.
    }
  };

  for (const path of FALLBACK_PATHS) addUrl(path);

  const $ = cheerio.load(html || '');
  $('a[href]').each((_, el) => {
    const href = $(el).attr('href') || '';
    try {
      const resolved = new URL(href, finalUrl);
      if (resolved.origin !== page.origin) return;
      const path = resolved.pathname.toLowerCase();
      const interesting =
        /^\/(blog|blogs|news|wordpress|wp)(\/|$)/.test(path) ||
        path.includes('/wp-content/') ||
        path.includes('/wp-includes/') ||
        path.includes('/wp-json');
      if (!interesting) return;
      const top = `/${path.split('/').filter(Boolean)[0] || ''}/`;
      addUrl(top);
    } catch {
      // Ignore malformed links.
    }
  });

  return [...found.values()].slice(0, 4);
}

/**
 * Fetch a few same-site candidates and return the first page that is WordPress.
 */
export async function discoverRelatedWordPressPage({
  html,
  finalUrl,
  fetchFn,
  maxPages = 3,
  timeoutMs = 8_000,
}) {
  if (!fetchFn) return null;
  const urls = collectSameSiteCandidates(html, finalUrl).slice(0, maxPages);
  const checked = [];

  for (const url of urls) {
    checked.push(url);
    try {
      const res = await fetchFn(url, {
        timeoutMs,
        maxBytes: 500 * 1024,
        maxRedirects: 3,
        truncateOnLimit: true,
      });
      if (!res || res.status !== 200 || !res.body) continue;
      const finalPageUrl = res.url || url;
      const signals = extractWordPressSignals({
        html: res.body,
        headers: res.headers,
        finalUrl: finalPageUrl,
      });
      if (signals.isWordPress) {
        return {
          url: finalPageUrl,
          html: res.body,
          headers: res.headers || {},
          checked,
        };
      }
    } catch {
      // A blocked extra page must not fail the main scan.
    }
  }

  return { url: null, html: '', headers: {}, checked };
}
