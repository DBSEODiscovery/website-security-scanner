import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { extractFeedItems, scanWordPressPublicContent } from '../src/scanner/wordpressContent.js';

describe('wordpressContent - RSS feed and recent post checks', () => {
  it('extracts titles and links from a WordPress RSS feed', () => {
    const items = extractFeedItems(`
      <rss><channel>
        <item><title>Hello</title><link>https://blog.example/hello/</link></item>
      </channel></rss>
    `);
    assert.equal(items.length, 1);
    assert.equal(items[0].title, 'Hello');
    assert.equal(items[0].link, 'https://blog.example/hello/');
  });

  it('flags spam in the feed and on the infected post', async () => {
    const result = await scanWordPressPublicContent({
      wordpressBase: 'https://blog.example/blog',
      fetchFn: async (url) => {
        if (String(url).includes('/feed')) {
          return {
            status: 200,
            url,
            body: '<rss><channel><item><title>Oil</title><link>https://blog.example/blog/oil/</link><description>online casino for online gambling</description></item></channel></rss>',
          };
        }
        return {
          status: 200,
          url,
          body: '<html><body><p>online casino for online gambling</p></body></html>',
        };
      },
    });

    const ruleIds = new Set(result.findings.map((finding) => finding.ruleId));
    assert.ok(ruleIds.has('wordpress-feed-spam'));
    assert.ok(ruleIds.has('visible-spam-injection'));
  });
});
