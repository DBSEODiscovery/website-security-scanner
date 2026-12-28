import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { compareBrowserAndGooglebot } from '../src/scanner/cloakingCheck.js';

describe('cloakingCheck - Browser vs Googlebot comparison', () => {
  it('returns no findings when browser and Googlebot see matching content', () => {
    const html = '<html><head><title>My Site</title></head><body><h1>Hello World</h1><p>Welcome to our clean business website with helpful guides and contact details.</p></body></html>';
    const result = compareBrowserAndGooglebot({
      browserRes: { url: 'https://example.com/', status: 200, body: html },
      botRes: { url: 'https://example.com/', status: 200, body: html },
    });
    assert.equal(result.findings.length, 0);
    assert.equal(result.couldNotCheck.length, 0);
    assert.equal(result.comparison.textSimilarity, 1);
  });

  it('reports couldNotCheck (NOT cloaking) when WAF blocks Googlebot UA with 403', () => {
    const result = compareBrowserAndGooglebot({
      browserRes: { url: 'https://example.com/', status: 200, body: '<html><body>Normal page</body></html>' },
      botRes: { url: 'https://example.com/', status: 403, body: 'Forbidden' },
    });
    assert.equal(result.findings.length, 0);
    assert.equal(result.couldNotCheck.length, 1);
    assert.match(result.couldNotCheck[0], /403/);
  });

  it('flags Googlebot redirect to a different domain as Suspicious', () => {
    const result = compareBrowserAndGooglebot({
      browserRes: { url: 'https://example.com/', status: 200, body: '<html><body>Home</body></html>' },
      botRes: { url: 'https://spam-target.example/', status: 200, body: '<html><body>Spam</body></html>' },
    });
    assert.equal(result.findings[0].ruleId, 'cloaking-redirect-mismatch');
    assert.equal(result.findings[0].confidence, 'Suspicious');
  });

  it('flags extra spam keywords served only to Googlebot', () => {
    const browserHtml = '<html><head><title>Bakery Shop</title></head><body><h1>Fresh Bread</h1><p>We bake sourdough bread and croissants daily in our local family bakery shop.</p></body></html>';
    const botHtml = '<html><head><title>Online Casino</title></head><body><h1>Best Casino</h1><p>Play online casino poker and buy cheap viagra and cialis now with payday loan offers.</p></body></html>';
    const result = compareBrowserAndGooglebot({
      browserRes: { url: 'https://example.com/', status: 200, body: browserHtml },
      botRes: { url: 'https://example.com/', status: 200, body: botHtml },
    });
    assert.equal(result.findings[0].ruleId, 'cloaking-spam-content');
    assert.equal(result.findings[0].severity, 'High');
    assert.equal(result.findings[0].confidence, 'Suspicious');
  });
});
