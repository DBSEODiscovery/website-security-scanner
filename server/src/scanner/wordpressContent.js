import { analyzeCode, findSpamKeywordHits, isLikelySpamInjection } from './codeAnalysis.js';
import { createFinding } from './findings.js';

function decodeXml(text) {
  return String(text || '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#039;|&apos;/g, "'")
    .replace(/&amp;/g, '&')
    .trim();
}

export function extractFeedItems(xml) {
  const items = [];
  const chunks = String(xml || '').split(/<item[\s>]/i).slice(1);
  for (const chunk of chunks) {
    const title = decodeXml((chunk.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || '');
    const link = decodeXml((chunk.match(/<link[^>]*>([\s\S]*?)<\/link>/i) || [])[1] || '');
    items.push({ title, link, content: chunk });
  }
  return items;
}

function uniqueUrls(urls) {
  const seen = new Set();
  const out = [];
  for (const url of urls) {
    if (!url || seen.has(url)) continue;
    seen.add(url);
    out.push(url);
  }
  return out;
}

/**
 * Check the public WordPress RSS feed and a few recent posts.
 * Hacked blogs often keep spam inside posts that never appear on the homepage.
 */
export async function scanWordPressPublicContent({
  wordpressBase,
  fetchFn,
  analyzeCodeFn = analyzeCode,
  maxPosts = 6,
  timeoutMs = 8_000,
}) {
  const findings = [];
  const couldNotCheck = [];
  const checkedUrls = [];
  if (!wordpressBase || !fetchFn) {
    return { findings, couldNotCheck, checkedUrls };
  }

  const base = String(wordpressBase).replace(/\/$/, '');
  const feedUrls = [`${base}/feed/`, `${base}/rss/`];
  let items = [];

  for (const feedUrl of feedUrls) {
    try {
      const res = await fetchFn(feedUrl, {
        timeoutMs,
        maxBytes: 800 * 1024,
        maxRedirects: 3,
        truncateOnLimit: true,
      });
      checkedUrls.push(feedUrl);
      if (!res || res.status !== 200 || !res.body) continue;
      items = extractFeedItems(res.body);
      if (items.length > 0) {
        const feedHits = findSpamKeywordHits(decodeXml(res.body.replace(/<[^>]+>/g, ' ')));
        if (isLikelySpamInjection(feedHits)) {
          findings.push(
            createFinding({
              ruleId: 'wordpress-feed-spam',
              title: `Spam content found in the WordPress RSS feed (${feedHits.map((hit) => hit.word).join(', ')})`,
              severity: 'High',
              confidence: 'Suspicious',
              category: 'Code Analysis',
              evidence: {
                url: res.url || feedUrl,
                snippet: feedHits[0].snippet,
                detail: 'The public RSS feed contains casino, pharma, or similar spam text inside WordPress posts.',
              },
              risk: 'Search engines read the RSS feed. Injected spam posts can harm rankings even when the homepage looks clean.',
              fix: {
                where: 'Infected WordPress posts listed in the RSS feed',
                exactFileKnown: false,
                steps: [
                  'Open the RSS feed URL and find the post that contains the spam sentence.',
                  'Edit that post in WordPress and remove the unrelated spam paragraph.',
                  'Review other recent posts and users that can publish content.',
                ],
                verify: 'Reload the RSS feed and confirm the spam text is gone.',
              },
            })
          );
        }
        break;
      }
    } catch (err) {
      couldNotCheck.push(`WordPress feed ${feedUrl}: ${err.message}`);
    }
  }

  const spamPostUrls = items
    .filter((item) => isLikelySpamInjection(findSpamKeywordHits(decodeXml(item.content.replace(/<[^>]+>/g, ' ')))))
    .map((item) => item.link);
  const recentPostUrls = items.map((item) => item.link).filter(Boolean);
  const postUrls = uniqueUrls([...spamPostUrls, ...recentPostUrls]).slice(0, maxPosts);

  for (const postUrl of postUrls) {
    try {
      const res = await fetchFn(postUrl, {
        timeoutMs,
        maxBytes: 800 * 1024,
        maxRedirects: 3,
        truncateOnLimit: true,
      });
      checkedUrls.push(postUrl);
      if (!res || res.status !== 200 || !res.body) continue;
      const analysis = await analyzeCodeFn({
        html: res.body,
        finalUrl: res.url || postUrl,
        redirects: res.redirects || [],
        fetchFn,
      });
      findings.push(...analysis.findings);
    } catch (err) {
      couldNotCheck.push(`WordPress post ${postUrl}: ${err.message}`);
    }
  }

  return { findings, couldNotCheck, checkedUrls };
}
