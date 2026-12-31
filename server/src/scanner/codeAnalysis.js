import * as cheerio from 'cheerio';
import { createFinding } from './findings.js';

const MINER_DOMAINS = [
  'coinhive.com',
  'coin-hive.com',
  'authedmine.com',
  'crypto-loot.com',
  'cryptoloot.pro',
  'jsecoin.com',
  'coinimp.com',
  'webminepool.com',
  'minero.cc',
  'mineralt.io',
  'webmine.cz',
  'monerominer.rocks',
  'deepminer.net',
  'coinerra.com',
];

const MINER_CODE_PATTERNS = [
  { name: 'CoinHive API', regex: /CoinHive\.(?:Anonymous|User|Token)/i },
  { name: 'CryptoLoot Miner', regex: /CRLT\.Anonymous|Client\.Anonymous\s*\(/i },
  { name: 'CoinImp / WebMinePool', regex: /new\s+(?:Client|WMP)\.Anonymous\s*\(|server:\s*['"][^'"]*webminepool/i },
  { name: 'CryptoNight WASM miner', regex: /CryptonightWASMWrapper|cryptonight\.wasm/i },
];

const OBFUSCATION_PATTERNS = [
  {
    id: 'eval-atob',
    label: 'eval() combined with Base64 decoding (atob)',
    regex: /\beval\s*\(\s*atob\s*\(/i,
  },
  {
    id: 'function-atob',
    label: 'Dynamic Function() constructor with atob()',
    regex: /\b(?:new\s+)?Function\s*\([^)]*atob\s*\(/i,
  },
  {
    id: 'dean-edwards-packer',
    label: 'Packed JavaScript (eval(function(p,a,c,k,e,d)))',
    regex: /eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[rd]\s*\)/i,
  },
  {
    id: 'eval-unescape',
    label: 'eval() or document.write() with unescape()',
    regex: /(?:eval|document\.write)\s*\(\s*unescape\s*\(/i,
  },
  {
    id: 'fromcharcode-chain',
    label: 'Long String.fromCharCode() obfuscated sequence',
    regex: /String\.fromCharCode\s*\(\s*(?:\d+\s*,\s*){10,}\d+\s*\)/i,
  },
  {
    id: 'hex-escape-blob',
    label: 'Dense hex-escaped string payload (\\xNN)',
    regex: /(?:\\x[0-9a-fA-F]{2}){20,}/,
  },
  {
    id: 'unicode-escape-blob',
    label: 'Dense unicode-escaped string payload (\\uNNNN)',
    regex: /(?:\\u[0-9a-fA-F]{4}){16,}/,
  },
];

function isEmojiOrJoinerEscape(blob) {
  const codes = [...String(blob).matchAll(/\\u([0-9a-fA-F]{4})/g)].map((match) =>
    Number.parseInt(match[1], 16)
  );
  if (codes.length < 8) return false;
  const emojiish = codes.filter(
    (code) =>
      (code >= 0xd800 && code <= 0xdfff) ||
      code === 0x200d ||
      code === 0x200b ||
      code === 0xfe0f
  ).length;
  return emojiish / codes.length >= 0.6;
}

const SPAM_KEYWORDS_REGEX =
  /\b(viagra|cialis|levitra|casino|poker|slot\s*gacor|online\s*gambling|sportsbook|payday\s*loan|buy\s*cheap\s*meds|replica\s*watch|escort|betting\s*tips|crypto\s*doubler|free\s*spins)\b/i;

const STRONG_SPAM_WORDS = new Set([
  'online gambling',
  'slot gacor',
  'buy cheap meds',
  'replica watch',
  'crypto doubler',
  'free spins',
  'payday loan',
  'betting tips',
  'sportsbook',
]);

export function isLikelySpamInjection(hits) {
  if (!Array.isArray(hits) || hits.length === 0) return false;
  if (hits.length >= 2) return true;
  return hits.some((hit) => STRONG_SPAM_WORDS.has(hit.word));
}

export function findSpamKeywordHits(text) {
  const re = new RegExp(SPAM_KEYWORDS_REGEX.source, 'gi');
  const hits = [];
  const seen = new Set();
  let match;
  while ((match = re.exec(String(text || ''))) !== null) {
    const word = match[0].toLowerCase().replace(/\s+/g, ' ');
    if (seen.has(word)) continue;
    seen.add(word);
    const idx = match.index ?? 0;
    hits.push({
      word,
      snippet: String(text).slice(Math.max(0, idx - 70), idx + 110).replace(/\s+/g, ' ').trim(),
    });
  }
  return hits;
}

function isSearchResultsPage(finalUrl, title = '') {
  try {
    if (new URL(finalUrl).searchParams.has('s')) return true;
  } catch {
    // Ignore invalid URLs.
  }
  return /^you searched for\b/i.test(String(title || '').trim());
}

const KNOWN_LEGIT_HIDDEN_IFRAME_HOSTS = [
  'www.googletagmanager.com',
  'googletagmanager.com',
  'www.facebook.com',
  'connect.facebook.net',
  'bid.g.doubleclick.net',
  'td.doubleclick.net',
  'www.google.com',
  'maps.google.com',
  'www.gstatic.com',
  'www.recaptcha.net',
  'recaptcha.google.com',
  'www.youtube.com',
  'youtube.com',
  'www.youtube-nocookie.com',
  'player.vimeo.com',
];

function isHiddenStyle(styleAttr = '') {
  const s = styleAttr.toLowerCase().replace(/\s+/g, '');
  if (!s) return false;
  if (s.includes('display:none')) return true;
  if (s.includes('visibility:hidden')) return true;
  if (/(?:^|;)opacity:0(?:[;]|$)/.test(s)) return true;
  if (/(?:^|;)font-size:0(?:px|em|rem|%)?(?:[;]|$)/.test(s)) return true;
  if (/text-indent:-\d{3,}/.test(s)) return true;
  if (/(?:left|top|right|margin-left):-\d{3,}/.test(s)) return true;
  if (/clip:rect\(0/.test(s)) return true;
  return false;
}

function isTinyDimension(attrValue) {
  if (attrValue === undefined || attrValue === null || attrValue === '') return false;
  const cleaned = String(attrValue).toLowerCase().replace(/px$/, '').trim();
  const num = Number(cleaned);
  return Number.isFinite(num) && num >= 0 && num <= 1;
}

function isHiddenElement($el) {
  if ($el.attr('hidden') !== undefined) return true;
  const style = $el.attr('style') || '';
  if (isHiddenStyle(style)) return true;

  // Check inline width/height styles too
  const compact = style.toLowerCase().replace(/\s+/g, '');
  const widthStyle = compact.match(/(?:^|;)width:([0-9.]+)px/);
  const heightStyle = compact.match(/(?:^|;)height:([0-9.]+)px/);
  if (widthStyle && Number(widthStyle[1]) <= 1) return true;
  if (heightStyle && Number(heightStyle[1]) <= 1) return true;

  if (isTinyDimension($el.attr('width')) || isTinyDimension($el.attr('height'))) {
    return true;
  }
  return false;
}

function hasHiddenAncestor($el) {
  let current = $el.parent();
  let depth = 0;
  while (current && current.length && depth < 5) {
    const tag = (current.get(0)?.tagName || '').toLowerCase();
    if (tag === 'body' || tag === 'html') break;
    if (current.attr('hidden') !== undefined || isHiddenStyle(current.attr('style') || '')) {
      return true;
    }
    current = current.parent();
    depth += 1;
  }
  return false;
}

function safeHostname(urlStr, baseUrl) {
  try {
    return new URL(urlStr, baseUrl).hostname.toLowerCase();
  } catch {
    return '';
  }
}

function getBaseDomain(hostname) {
  const clean = (hostname || '').toLowerCase().replace(/^www\./, '');
  const parts = clean.split('.');
  if (parts.length <= 2) return clean;
  return parts.slice(-2).join('.');
}

function isExternalUrl(candidate, pageUrl) {
  if (!candidate) return false;
  const trimmed = candidate.trim();
  if (
    trimmed.startsWith('#') ||
    trimmed.startsWith('mailto:') ||
    trimmed.startsWith('tel:') ||
    trimmed.startsWith('javascript:')
  ) {
    return false;
  }
  try {
    const resolved = new URL(trimmed, pageUrl);
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return false;
    return getBaseDomain(resolved.hostname) !== getBaseDomain(new URL(pageUrl).hostname);
  } catch {
    return false;
  }
}

function analyzeScriptCode(code, sourceUrl, findings, seenObfuscation, seenMiner) {
  if (!code || typeof code !== 'string') return;

  for (const miner of MINER_CODE_PATTERNS) {
    if (miner.regex.test(code) && !seenMiner.has(miner.name)) {
      seenMiner.add(miner.name);
      const match = code.match(miner.regex);
      findings.push(
        createFinding({
          ruleId: 'crypto-miner-code',
          title: `Suspicious crypto miner pattern detected (${miner.name})`,
          severity: 'High',
          confidence: 'Suspicious',
          category: 'Code Analysis',
          evidence: {
            url: sourceUrl,
            snippet: match ? match[0] : miner.name,
            detail: 'Script code matched a known browser crypto-mining signature. Heuristic match — review manually.',
          },
          risk: 'Unauthorized crypto miners drain visitors\' CPU and battery, slow down the website, and can cause browsers or security tools to block the site.',
          fix: {
            where: 'HTML template, theme header/footer files, or compromised JS file (check the script URL shown above)',
            exactFileKnown: sourceUrl.endsWith('.js'),
            steps: [
              'Open the page source or theme/plugin files containing the matched script snippet.',
              'If you did not intentionally add a miner, remove the script and check how it was inserted (compromised admin account, outdated plugin, or injected JS file).',
              'Rotate hosting, FTP, database, and CMS admin passwords after cleanup.',
            ],
            verify: 'Run this scan again and confirm the miner signature is gone.',
          },
        })
      );
    }
  }

  for (const pattern of OBFUSCATION_PATTERNS) {
    const match = code.match(pattern.regex);
    if (match && pattern.id === 'unicode-escape-blob' && isEmojiOrJoinerEscape(match[0])) {
      continue;
    }
    if (match && !seenObfuscation.has(pattern.id)) {
      seenObfuscation.add(pattern.id);
      const idx = match.index ?? 0;
      const snippet = code.slice(Math.max(0, idx - 30), Math.min(code.length, idx + 180));
      findings.push(
        createFinding({
          ruleId: `obfuscated-js-${pattern.id}`,
          title: `Suspicious obfuscated JavaScript: ${pattern.label}`,
          severity: 'Medium',
          confidence: 'Suspicious',
          category: 'Code Analysis',
          evidence: {
            url: sourceUrl,
            snippet,
            detail: 'Heuristic match for heavily obfuscated or dynamically evaluated JavaScript. Not confirmed malware — review manually.',
          },
          risk: 'Legitimate libraries sometimes minify code, but eval/atob/hex-escaped payloads are commonly used to hide injected redirects, skimmers, or spam scripts.',
          fix: {
            where: sourceUrl.endsWith('.js')
              ? `Script file: ${sourceUrl}`
              : 'Theme template files (header.php / footer.php / functions.php), CMS custom HTML blocks, or injected scripts',
            exactFileKnown: sourceUrl.endsWith('.js'),
            steps: [
              'Locate the script containing the snippet shown in evidence.',
              'Verify whether a trusted plugin or vendor legitimately generated it (for example a license checker or analytics widget).',
              'If unknown, back up the site, decode/inspect it safely offline (do not run it), and remove unauthorized code.',
              'Check recent file modifications and update all plugins, themes, and admin passwords.',
            ],
            verify: 'Scan the site again and check that no unexpected obfuscated script remains.',
          },
        })
      );
    }
  }
}

/**
 * Passively analyze HTML (and optionally up to 3 same-origin external JS files)
 * for hidden iframes, obfuscated JS, crypto miners, hidden spam links, and suspicious redirects.
 */
export async function analyzeCode({
  html,
  finalUrl,
  redirects = [],
  fetchFn = null,
  maxExternalScripts = 3,
}) {
  const findings = [];
  const couldNotCheck = [];
  const stats = {
    inlineScriptsChecked: 0,
    externalScriptsChecked: 0,
    iframesFound: 0,
    hiddenIframesFound: 0,
    hiddenLinksFound: 0,
  };

  if (typeof html !== 'string' || html.trim().length === 0) {
    return {
      findings,
      couldNotCheck: ['Response body was empty; code analysis could not run.'],
      stats,
    };
  }

  const $ = cheerio.load(html);
  const pageOrigin = new URL(finalUrl).origin;
  const pageBaseDomain = getBaseDomain(new URL(finalUrl).hostname);

  // 1. HTTP Redirect Chain check
  if (Array.isArray(redirects) && redirects.length > 0) {
    const finalHost = new URL(finalUrl).hostname;
    const initialHost = new URL(redirects[0].from).hostname;
    const crossedDomain = getBaseDomain(initialHost) !== getBaseDomain(finalHost);

    if (crossedDomain) {
      findings.push(
        createFinding({
          ruleId: 'cross-domain-http-redirect',
          title: `HTTP redirect moves visitor to a different domain (${finalHost})`,
          severity: 'Medium',
          confidence: 'Suspicious',
          category: 'Redirects',
          evidence: {
            url: redirects[0].from,
            snippet: redirects.map((r) => `${r.from} --(${r.status})--> ${r.to}`).join(' | '),
            detail: `Initial domain "${initialHost}" redirected to "${finalHost}". Confirm this domain change is intentional.`,
          },
          risk: 'Domain redirects are often legitimate (brand renames or regional sites), but hijacked sites also use redirects to send visitors to spam or phishing domains.',
          fix: {
            where: 'DNS / domain registrar, hosting redirect rules, .htaccess, or Nginx config',
            exactFileKnown: false,
            steps: [
              `Verify whether redirecting from ${initialHost} to ${finalHost} is intentional.`,
              'If unexpected, inspect .htaccess, Nginx/Apache configs, and CMS site URL settings for unauthorized redirect rules.',
            ],
            verify: 'Run this scan again after fixing or confirming the redirect.',
          },
        })
      );
    }

    if (redirects.length >= 4) {
      findings.push(
        createFinding({
          ruleId: 'excessive-redirects',
          title: `Long redirect chain detected (${redirects.length} hops)`,
          severity: 'Low',
          confidence: 'Confirmed',
          category: 'Redirects',
          evidence: {
            url: redirects[0].from,
            snippet: redirects.map((r) => `${r.status} -> ${r.to}`).join(' | '),
            detail: 'Multiple chained redirects slow down loading and can hide suspicious hops.',
          },
          risk: 'Chained redirects hurt performance, SEO, and can mask unwanted redirects to third-party pages.',
          fix: {
            where: 'Server redirect rules (.htaccess / Nginx / CDN Page Rules)',
            exactFileKnown: false,
            steps: [
              'Point the initial URL directly to the final destination in a single 301 redirect.',
            ],
            verify: 'Scan again and confirm only 0-1 redirects occur.',
          },
        })
      );
    }
  }

  // 2. Hidden iframes
  $('iframe').each((_, el) => {
    stats.iframesFound += 1;
    const $el = $(el);
    const src = $el.attr('src') || '';
    const host = safeHostname(src, finalUrl);

    if (isHiddenElement($el) || hasHiddenAncestor($el)) {
      if (KNOWN_LEGIT_HIDDEN_IFRAME_HOSTS.includes(host)) {
        return; // Avoid noisy false positives from standard analytics noscript tags
      }
      stats.hiddenIframesFound += 1;
      const snippet = $.html($el).slice(0, 260);
      findings.push(
        createFinding({
          ruleId: 'hidden-iframe',
          title: 'Suspicious hidden iframe detected',
          severity: 'Medium',
          confidence: 'Suspicious',
          category: 'Code Analysis',
          evidence: {
            url: finalUrl,
            snippet,
            detail: src
              ? `Iframe loads "${src}" while hidden from normal view.`
              : 'Iframe is hidden using CSS, zero/1px dimensions, or hidden attribute.',
          },
          risk: 'Hidden iframes are sometimes used by legitimate tracking widgets, but attackers also inject them to load malicious pages or steal clicks silently.',
          fix: {
            where: 'HTML template, theme files (header.php / footer.php), or injected plugin/widget block',
            exactFileKnown: false,
            steps: [
              'Search your theme/template files and CMS HTML widgets for the iframe URL or snippet shown above.',
              'If it belongs to a known analytics or chat tool, confirm the domain is trusted.',
              'If unrecognized, remove the iframe and check recently modified files and admin accounts.',
            ],
            verify: 'Scan again and confirm the hidden iframe is removed.',
          },
        })
      );
    }
  });

  // 3. Script analysis (src miner check + inline JS + capped same-origin external JS)
  const seenObfuscation = new Set();
  const seenMiner = new Set();
  const sameOriginScripts = [];

  $('script').each((_, el) => {
    const $el = $(el);
    const src = $el.attr('src');

    if (src) {
      const host = safeHostname(src, finalUrl);
      const isMinerDomain = MINER_DOMAINS.some((d) => host === d || host.endsWith(`.${d}`));
      if (isMinerDomain && !seenMiner.has(host)) {
        seenMiner.add(host);
        findings.push(
          createFinding({
            ruleId: 'crypto-miner-domain',
            title: `Known crypto miner script domain referenced (${host})`,
            severity: 'High',
            confidence: 'Suspicious',
            category: 'Code Analysis',
            evidence: {
              url: finalUrl,
              snippet: $.html($el).slice(0, 260),
              detail: `External script references "${host}", a known browser crypto-mining domain.`,
            },
            risk: 'Browser crypto miners use visitors\' CPU power without consent, slow down devices, and may trigger browser or antivirus warnings.',
            fix: {
              where: 'Theme header/footer files, CMS custom script settings, or compromised JS/HTML file',
              exactFileKnown: false,
              steps: [
                `Search your site files and CMS database for "${host}".`,
                'Remove the script tag completely if you did not intentionally integrate it.',
                'Investigate how it entered the site (update plugins/themes and change admin/hosting passwords).',
              ],
              verify: 'Scan again and confirm no miner script URL appears on the page.',
            },
          })
        );
      }

      // Queue up to N same-origin scripts for passive inspection
      try {
        const resolved = new URL(src, finalUrl);
        if (
          resolved.origin === pageOrigin &&
          !sameOriginScripts.includes(resolved.href) &&
          sameOriginScripts.length < maxExternalScripts
        ) {
          sameOriginScripts.push(resolved.href);
        }
      } catch {
        // Ignore malformed script src
      }
    } else {
      const inlineCode = $el.html() || '';
      if (inlineCode.trim()) {
        stats.inlineScriptsChecked += 1;
        analyzeScriptCode(inlineCode, finalUrl, findings, seenObfuscation, seenMiner);

        // Suspicious JS redirect check in inline scripts
        const jsRedirectMatch = inlineCode.match(
          /(?:window\.location(?:\.href)?|location\.replace|location\.assign)\s*(?:=|\()\s*['"](https?:\/\/[^'"]+)['"]/i
        );
        if (jsRedirectMatch) {
          const targetUrl = jsRedirectMatch[1];
          const targetDomain = getBaseDomain(safeHostname(targetUrl, finalUrl));
          if (targetDomain && targetDomain !== pageBaseDomain) {
            findings.push(
              createFinding({
                ruleId: 'suspicious-js-redirect',
                title: `JavaScript redirects visitors to an external domain (${targetDomain})`,
                severity: 'Medium',
                confidence: 'Suspicious',
                category: 'Redirects',
                evidence: {
                  url: finalUrl,
                  snippet: jsRedirectMatch[0],
                  detail: `Inline script redirects to external URL: ${targetUrl}`,
                },
                risk: 'External JavaScript redirects can silently send visitors to phishing, scam, or spam pages even when the initial HTTP status is 200.',
                fix: {
                  where: 'Inline <script> in page HTML, theme files, or injected CMS content',
                  exactFileKnown: false,
                  steps: [
                    'Search your codebase or CMS custom JS sections for the target URL shown in evidence.',
                    'Confirm whether this redirect is intentional (for example an affiliate or app handoff).',
                    'If unexpected, remove it and review recent admin logins and plugin/theme updates.',
                  ],
                  verify: 'Scan again and confirm the unexpected JavaScript redirect is gone.',
                },
              })
            );
          }
        }
      }
    }
  });

  // Optionally fetch a few same-origin external JS files
  if (fetchFn && sameOriginScripts.length > 0) {
    for (const scriptUrl of sameOriginScripts) {
      try {
        const res = await fetchFn(scriptUrl, {
          timeoutMs: 5_000,
          maxBytes: 256 * 1024,
          maxRedirects: 2,
          truncateOnLimit: true,
        });
        if (res.status === 200 && res.body) {
          stats.externalScriptsChecked += 1;
          analyzeScriptCode(res.body, scriptUrl, findings, seenObfuscation, seenMiner);
        }
      } catch (err) {
        couldNotCheck.push(`External script ${scriptUrl}: ${err.message}`);
      }
    }
  }

  // 4. Meta refresh redirect check
  $('meta[http-equiv]').each((_, el) => {
    const equiv = ($(el).attr('http-equiv') || '').toLowerCase();
    if (equiv !== 'refresh') return;
    const content = $(el).attr('content') || '';
    const urlMatch = content.match(/url\s*=\s*['"]?([^'";\s]+)/i);
    if (!urlMatch) return;
    const target = urlMatch[1];
    if (isExternalUrl(target, finalUrl)) {
      findings.push(
        createFinding({
          ruleId: 'meta-refresh-external',
          title: 'Suspicious HTML meta-refresh redirect to external domain',
          severity: 'Medium',
          confidence: 'Suspicious',
          category: 'Redirects',
          evidence: {
            url: finalUrl,
            snippet: $.html($(el)).slice(0, 240),
            detail: `Meta refresh redirects to "${target}".`,
          },
          risk: 'Meta-refresh tags pointing to other domains are sometimes abused on compromised pages to redirect visitors without altering server configs.',
          fix: {
            where: 'Page <head> section (header.php, index.html, or SEO/redirect plugin)',
            exactFileKnown: false,
            steps: [
              'Inspect the <head> tag of the page for the meta refresh element shown above.',
              'If unintentional, remove it and replace intentional redirects with proper HTTP 301 server redirects.',
            ],
            verify: 'Scan again and confirm the meta refresh tag is removed.',
          },
        })
      );
    }
  });

  // 5. Visible spam injection in page text (common on hacked WordPress posts)
  const pageTitle = $('title').first().text();
  if (!isSearchResultsPage(finalUrl, pageTitle)) {
    const visibleRoot = cheerio.load(html);
    visibleRoot('script, style, noscript, svg').remove();
    const visibleText = visibleRoot('body').text().replace(/\s+/g, ' ').trim();
    const spamHits = findSpamKeywordHits(visibleText);
    if (isLikelySpamInjection(spamHits)) {
      findings.push(
        createFinding({
          ruleId: 'visible-spam-injection',
          title: `Spam content found in public page text (${spamHits.map((hit) => hit.word).join(', ')})`,
          severity: 'High',
          confidence: 'Suspicious',
          category: 'Code Analysis',
          evidence: {
            url: finalUrl,
            snippet: spamHits[0].snippet,
            detail: `Visible page text contains spam keyword(s): ${spamHits.map((hit) => hit.word).join(', ')}. This is a common sign of hacked WordPress posts or SEO spam injection.`,
          },
          risk: 'Injected casino, pharma, or gambling text can get a site flagged by Google, damage search rankings, and indicate that posts or the database were altered.',
          fix: {
            where: 'WordPress posts/pages, theme templates, widgets, or the database content table',
            exactFileKnown: false,
            steps: [
              'Open the page URL in evidence and search the article text for the spam sentence.',
              'Edit the post in WordPress admin and delete the unrelated casino/pharma paragraph.',
              'Check other posts, the RSS feed, and recently modified content for the same injection.',
              'Change WordPress, hosting, FTP, and database passwords, then update plugins and themes.',
            ],
            verify: 'Open the same post and RSS feed again and confirm the spam sentence is gone.',
          },
        })
      );
    }
  }

  // 6. Hidden spam links
  const hiddenSpamSamples = [];
  $('a[href]').each((_, el) => {
    const $el = $(el);
    const href = $el.attr('href') || '';
    if (!isExternalUrl(href, finalUrl)) return;
    if (!isHiddenElement($el) && !hasHiddenAncestor($el)) return;

    stats.hiddenLinksFound += 1;
    const anchorText = $el.text().replace(/\s+/g, ' ').trim();
    const isSpamKeyword = SPAM_KEYWORDS_REGEX.test(`${anchorText} ${href}`);
    hiddenSpamSamples.push({
      href,
      text: anchorText.slice(0, 60),
      isSpamKeyword,
      snippet: $.html($el).slice(0, 180),
    });
  });

  if (hiddenSpamSamples.length > 0) {
    const spamKeywordHits = hiddenSpamSamples.filter((s) => s.isSpamKeyword);
    const sampleList = (spamKeywordHits.length > 0 ? spamKeywordHits : hiddenSpamSamples).slice(0, 3);
    const hasSpamKeywords = spamKeywordHits.length > 0;

    findings.push(
      createFinding({
        ruleId: hasSpamKeywords ? 'hidden-spam-links' : 'hidden-external-links',
        title: hasSpamKeywords
          ? `Suspicious hidden spam links detected (${hiddenSpamSamples.length} hidden external link(s))`
          : `Hidden external links detected (${hiddenSpamSamples.length})`,
        severity: hasSpamKeywords ? 'High' : 'Low',
        confidence: 'Suspicious',
        category: 'Code Analysis',
        evidence: {
          url: finalUrl,
          snippet: sampleList.map((s) => s.snippet).join(' | '),
          detail: hasSpamKeywords
            ? `${spamKeywordHits.length} hidden link(s) matched common spam keywords (casino, pharma, loans, etc.).`
            : 'External links appear hidden using CSS styles or hidden containers. Heuristic match — review manually.',
        },
        risk: hasSpamKeywords
          ? 'Hidden spam links are a classic sign of SEO link injection. Search engines can penalize your domain or flag it as compromised.'
          : 'Hidden links can be accidental CSS/UI elements (like mobile menus), or intentionally hidden spam backlinks. Verify manually.',
        fix: {
          where: 'Theme files (footer.php / header.php / sidebar.php), CMS posts/widgets, or database content',
          exactFileKnown: false,
          steps: [
            'Search your theme templates and CMS content for the href domains shown in evidence.',
            'If these links belong to hidden mobile menus or accessibility tags, no action is needed.',
            'If unexpected, remove them, check for unauthorized admin users, update plugins/themes, and change passwords.',
          ],
          verify: 'Scan again and check the page HTML source for the removed domains.',
        },
      })
    );
  }

  return { findings, couldNotCheck, stats };
}
