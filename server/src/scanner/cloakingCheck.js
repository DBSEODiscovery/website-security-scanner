import * as cheerio from 'cheerio';
import { createFinding } from './findings.js';

export const BROWSER_USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

export const GOOGLEBOT_USER_AGENT =
  'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';

const SPAM_KEYWORDS_REGEX =
  /\b(viagra|cialis|levitra|casino|poker|slot\s*gacor|online\s*gambling|sportsbook|payday\s*loan|buy\s*cheap\s*meds|replica\s*watch|escort|betting\s*tips)\b/gi;

function extractPageSignals(html, url) {
  const $ = cheerio.load(html || '');
  const title = $('title').first().text().replace(/\s+/g, ' ').trim();

  // Remove non-visible content before measuring text
  $('script, style, noscript, svg').remove();
  const visibleText = $('body').text().replace(/\s+/g, ' ').trim();

  const words = visibleText
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((w) => w.length >= 3);
  const wordSet = new Set(words);

  const pageHost = (() => {
    try {
      return new URL(url).hostname.toLowerCase().replace(/^www\./, '');
    } catch {
      return '';
    }
  })();

  const externalDomains = new Set();
  let externalLinkCount = 0;
  $('a[href]').each((_, el) => {
    const href = $(el).attr('href') || '';
    try {
      const resolved = new URL(href, url);
      if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return;
      const host = resolved.hostname.toLowerCase().replace(/^www\./, '');
      if (host && host !== pageHost) {
        externalLinkCount += 1;
        externalDomains.add(host);
      }
    } catch {
      // ignore invalid href
    }
  });

  const spamMatches = visibleText.match(SPAM_KEYWORDS_REGEX) || [];

  return {
    title,
    textLength: visibleText.length,
    wordCount: words.length,
    wordSet,
    externalLinkCount,
    externalDomains,
    spamKeywordCount: spamMatches.length,
  };
}

function jaccardSimilarity(setA, setB) {
  if (setA.size === 0 && setB.size === 0) return 1;
  if (setA.size === 0 || setB.size === 0) return 0;
  let intersection = 0;
  for (const item of setA) {
    if (setB.has(item)) intersection += 1;
  }
  const union = setA.size + setB.size - intersection;
  return union === 0 ? 1 : intersection / union;
}

/**
 * Pure comparison logic (easy to unit test with local fixtures).
 */
export function compareBrowserAndGooglebot({ browserRes, botRes }) {
  const findings = [];
  const couldNotCheck = [];

  if (!browserRes || !botRes) {
    return {
      findings,
      couldNotCheck: ['Missing browser or Googlebot response for comparison.'],
      comparison: null,
    };
  }

  // Many WAFs/CDNs block unverified Googlebot User-Agents with 403/429/503.
  // Do NOT misreport WAF bot blocking as malware cloaking!
  if ([403, 406, 429, 503].includes(botRes.status) && browserRes.status === 200) {
    couldNotCheck.push(
      `Site returned HTTP ${botRes.status} to the Googlebot User-Agent while returning 200 to a normal browser. Many firewalls/CDNs block unverified Googlebot requests by IP, so cloaking could not be confirmed.`
    );
    return {
      findings,
      couldNotCheck,
      comparison: {
        browserStatus: browserRes.status,
        botStatus: botRes.status,
        blockedByBotDefense: true,
      },
    };
  }

  const browserSignals = extractPageSignals(browserRes.body, browserRes.url);
  const botSignals = extractPageSignals(botRes.body, botRes.url);
  const similarity = jaccardSimilarity(browserSignals.wordSet, botSignals.wordSet);

  const browserHost = new URL(browserRes.url).hostname.toLowerCase();
  const botHost = new URL(botRes.url).hostname.toLowerCase();
  const extraBotLinks = botSignals.externalLinkCount - browserSignals.externalLinkCount;
  const extraBotSpam = botSignals.spamKeywordCount - browserSignals.spamKeywordCount;
  const titleChanged =
    browserSignals.title &&
    botSignals.title &&
    browserSignals.title.toLowerCase() !== botSignals.title.toLowerCase();

  const comparison = {
    browserStatus: browserRes.status,
    botStatus: botRes.status,
    browserUrl: browserRes.url,
    botUrl: botRes.url,
    browserTitle: browserSignals.title,
    botTitle: botSignals.title,
    browserWords: browserSignals.wordCount,
    botWords: botSignals.wordCount,
    textSimilarity: Number(similarity.toFixed(2)),
    browserExternalLinks: browserSignals.externalLinkCount,
    botExternalLinks: botSignals.externalLinkCount,
  };

  // Redirect to different domain for Googlebot
  if (browserHost !== botHost) {
    findings.push(
      createFinding({
        ruleId: 'cloaking-redirect-mismatch',
        title: 'Suspicious cloaking: Googlebot redirected to a different domain',
        severity: 'High',
        confidence: 'Suspicious',
        category: 'Cloaking',
        evidence: {
          url: botRes.url,
          snippet: `Browser URL: ${browserRes.url} | Googlebot URL: ${botRes.url}`,
          detail: 'The server redirected Googlebot to a different host than normal visitors.',
        },
        risk: 'Serving different destinations to search engine bots is a strong cloaking indicator that can cause spam rankings or Google penalties.',
        fix: {
          where: '.htaccess, Nginx config, wp-config.php, index.php, or active theme functions.php',
          exactFileKnown: false,
          steps: [
            'Search server configs (.htaccess / Nginx) and PHP files for "Googlebot", "HTTP_USER_AGENT", or conditional redirect rules.',
            'Confirm whether this redirect is an intentional pre-rendering/bot setup.',
            'If unauthorized, remove the conditional logic and audit recent file changes and admin logins.',
          ],
          verify: 'Run this scan again and compare browser vs Googlebot destinations.',
        },
      })
    );
    return { findings, couldNotCheck, comparison };
  }

  // Strong spam cloaking indicator (extra spam keywords or many extra external links shown only to Googlebot)
  if (extraBotSpam >= 2 || (extraBotLinks >= 10 && similarity < 0.7)) {
    findings.push(
      createFinding({
        ruleId: 'cloaking-spam-content',
        title: 'Suspicious cloaking: Googlebot receives extra spam or external links',
        severity: 'High',
        confidence: 'Suspicious',
        category: 'Cloaking',
        evidence: {
          url: botRes.url,
          snippet: `Title (Browser): "${browserSignals.title}" | Title (Googlebot): "${botSignals.title}" | External links: ${browserSignals.externalLinkCount} vs ${botSignals.externalLinkCount} | Similarity: ${Math.round(similarity * 100)}%`,
          detail: `Googlebot saw ${extraBotLinks} more external link(s) and ${extraBotSpam} more spam-keyword match(es) than a normal browser.`,
        },
        risk: 'Search engine cloaking hides spam pages or links from human owners while showing them to Google, which can lead to blacklisting and severe SEO penalties.',
        fix: {
          where: 'index.php, .htaccess, theme functions.php, or compromised WordPress plugin',
          exactFileKnown: false,
          steps: [
            'Compare the response in your terminal using curl with a normal User-Agent vs Googlebot User-Agent.',
            'Search server files for "Googlebot", "HTTP_USER_AGENT", "bot", or unfamiliar base64/eval blocks.',
            'Check Google Search Console -> Security Issues and URL Inspection to see what Google actually indexes.',
          ],
          verify: 'Scan again and confirm browser and Googlebot see matching titles, content, and links.',
        },
      })
    );
    return { findings, couldNotCheck, comparison };
  }

  // General major content mismatch (e.g. different title + low similarity)
  const bothHaveSubstantialText =
    Math.max(browserSignals.wordCount, botSignals.wordCount) >= 30;
  if (bothHaveSubstantialText && (similarity < 0.45 || (titleChanged && similarity < 0.65))) {
    findings.push(
      createFinding({
        ruleId: 'cloaking-content-mismatch',
        title: 'Suspicious content difference between browser and Googlebot views',
        severity: 'Medium',
        confidence: 'Suspicious',
        category: 'Cloaking',
        evidence: {
          url: botRes.url,
          snippet: `Browser (${browserSignals.wordCount} words): "${browserSignals.title}" | Googlebot (${botSignals.wordCount} words): "${botSignals.title}" | Similarity: ${Math.round(similarity * 100)}%`,
          detail: 'Page text or title differed substantially depending on User-Agent. Note: legitimate dynamic rendering or A/B tests can sometimes cause differences.',
        },
        risk: 'Unexpected User-Agent-based content differences may indicate SEO cloaking or a compromised PHP/server script.',
        fix: {
          where: 'Server routing (.htaccess / Nginx), index.php, functions.php, or bot/SEO pre-rendering rules',
          exactFileKnown: false,
          steps: [
            'Verify whether your site intentionally uses dynamic rendering / prerendering for search engine bots.',
            'If not intentional, search your codebase for "HTTP_USER_AGENT" or "Googlebot" checks.',
            'Inspect your page in Google Search Console -> URL Inspection -> View Crawled Page.',
          ],
          verify: 'Run this scan again and confirm text similarity is close to 100%.',
        },
      })
    );
  }

  return { findings, couldNotCheck, comparison };
}

/**
 * Fetch the target page as Googlebot and compare it with the already-fetched browser response.
 */
export async function checkCloaking(targetUrl, browserRes, { fetchFn, timeoutMs = 8_000, maxBytes = 1024 * 1024 }) {
  let botRes;
  try {
    botRes = await fetchFn(targetUrl, {
      timeoutMs,
      maxBytes,
      maxRedirects: 5,
      truncateOnLimit: true,
      headers: {
        'User-Agent': GOOGLEBOT_USER_AGENT,
      },
    });
  } catch (err) {
    return {
      findings: [],
      couldNotCheck: [`Googlebot fetch failed: ${err.message}`],
      comparison: null,
    };
  }

  return compareBrowserAndGooglebot({ browserRes, botRes });
}
