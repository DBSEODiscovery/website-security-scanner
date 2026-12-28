import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzeCode } from '../src/scanner/codeAnalysis.js';

describe('codeAnalysis - passive heuristic checks', () => {
  it('returns zero findings on clean benign HTML (including GTM noscript iframe)', async () => {
    const html = `
      <!doctype html>
      <html>
        <head><title>Clean Site</title></head>
        <body>
          <noscript><iframe src="https://www.googletagmanager.com/ns.html?id=GTM-XXXX" height="0" width="0" style="display:none;visibility:hidden"></iframe></noscript>
          <h1>Welcome</h1>
          <p>Normal business website content.</p>
          <a href="https://example.org/partner">Partner</a>
          <script>console.log('hello');</script>
        </body>
      </html>
    `;
    const result = await analyzeCode({ html, finalUrl: 'https://mysite.example/' });
    assert.equal(result.findings.length, 0);
  });

  it('detects suspicious hidden iframe as Suspicious', async () => {
    const html = `
      <html><body>
        <iframe src="https://shady.example/frame" width="0" height="0" style="display:none"></iframe>
      </body></html>
    `;
    const result = await analyzeCode({ html, finalUrl: 'https://mysite.example/' });
    const f = result.findings.find((item) => item.ruleId === 'hidden-iframe');
    assert.ok(f);
    assert.equal(f.confidence, 'Suspicious');
    assert.match(f.evidence.snippet, /shady\.example/);
  });

  it('detects obfuscated JS (eval+atob and hex escape blob) as Suspicious', async () => {
    const hexBlob = '\\x68\\x74\\x74\\x70'.repeat(6);
    const html = `
      <html><body>
        <script>eval(atob("YWxlcnQoMSk="));</script>
        <script>var payload = "${hexBlob}";</script>
      </body></html>
    `;
    const result = await analyzeCode({ html, finalUrl: 'https://mysite.example/' });
    const ruleIds = new Set(result.findings.map((f) => f.ruleId));
    assert.ok(ruleIds.has('obfuscated-js-eval-atob'));
    assert.ok(ruleIds.has('obfuscated-js-hex-escape-blob'));
    for (const f of result.findings) {
      assert.equal(f.confidence, 'Suspicious');
    }
  });

  it('does not flag emoji unicode escapes used by normal WordPress scripts', async () => {
    const emojiBlob = '\\ud83c\\udde8\\ud83c\\uddf6\\ud83c\\udde8\\u200b\\ud83c\\uddf6\\ud83c\\udff4\\udb40\\udc67\\udb40\\udc62\\udb40\\udc65\\udb40\\udc6e\\ud83c\\udff4\\u200b\\udb40\\udc67\\u200b\\udb40\\udc62';
    const html = `<html><body><script>var flags = "${emojiBlob}";</script></body></html>`;
    const result = await analyzeCode({ html, finalUrl: 'https://mysite.example/' });
    assert.equal(
      result.findings.some((f) => f.ruleId === 'obfuscated-js-unicode-escape-blob'),
      false
    );
  });

  it('detects crypto miner script domain and inline API', async () => {
    const html = `
      <html><body>
        <script src="https://coinhive.com/lib/coinhive.min.js"></script>
        <script>var miner = new CoinHive.Anonymous('FAKE-SITE-KEY');</script>
      </body></html>
    `;
    const result = await analyzeCode({ html, finalUrl: 'https://mysite.example/' });
    const ruleIds = new Set(result.findings.map((f) => f.ruleId));
    assert.ok(ruleIds.has('crypto-miner-domain'));
    assert.ok(ruleIds.has('crypto-miner-code'));
  });

  it('detects visible casino spam injected into an otherwise normal article', async () => {
    const html = `
      <html>
        <head><title>Why Are Soya Chunks the Ultimate Protein Boost for Vegetarians?</title></head>
        <body>
          <p>Good quality soya chunks provide better texture, taste and consistency.</p>
          <p>When choosing an online casino for online gambling, users and players should take into account the following:</p>
        </body>
      </html>
    `;
    const result = await analyzeCode({
      html,
      finalUrl: 'https://mysite.example/blog/soya-chunks/',
    });
    const finding = result.findings.find((item) => item.ruleId === 'visible-spam-injection');
    assert.ok(finding);
    assert.equal(finding.severity, 'High');
    assert.match(finding.evidence.snippet, /casino/i);
  });

  it('detects hidden spam links with spam keywords', async () => {
    const html = `
      <html><body>
        <div style="position:absolute; left:-9999px;">
          <a href="https://spam-casino.example/">best online casino free spins</a>
          <a href="https://cheap-pharma.example/">buy viagra</a>
        </div>
      </body></html>
    `;
    const result = await analyzeCode({ html, finalUrl: 'https://mysite.example/' });
    const f = result.findings.find((item) => item.ruleId === 'hidden-spam-links');
    assert.ok(f);
    assert.equal(f.severity, 'High');
    assert.equal(f.confidence, 'Suspicious');
  });

  it('detects meta refresh, inline JS external redirect, and cross-domain HTTP redirect', async () => {
    const html = `
      <html>
        <head>
          <meta http-equiv="refresh" content="0;url=https://other-dest.example/landing">
        </head>
        <body>
          <script>window.location.href = "https://other-js.example/go";</script>
        </body>
      </html>
    `;
    const result = await analyzeCode({
      html,
      finalUrl: 'https://mysite.example/',
      redirects: [{ from: 'https://origin.example/', status: 302, to: 'https://mysite.example/' }],
    });
    const ruleIds = new Set(result.findings.map((f) => f.ruleId));
    assert.ok(ruleIds.has('meta-refresh-external'));
    assert.ok(ruleIds.has('suspicious-js-redirect'));
    assert.ok(ruleIds.has('cross-domain-http-redirect'));
  });
});
