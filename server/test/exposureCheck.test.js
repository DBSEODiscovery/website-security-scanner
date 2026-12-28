import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  checkExposures,
  looksLikeDebugLog,
  looksLikeDirectoryListing,
} from '../src/scanner/exposureCheck.js';

describe('exposureCheck - debug.log and directory listing detection', () => {
  it('detects authentic PHP/WP debug.log content and ignores HTML soft-404s', () => {
    const realLog = '[28-Dec-2026 10:15:22 UTC] PHP Warning: Undefined variable $foo in /var/www/html/wp-content/themes/demo/index.php on line 42\n[28-Dec-2026 10:15:23 UTC] PHP Notice: Trying to access array offset on value of type null';
    assert.equal(looksLikeDebugLog(realLog, 'text/plain'), true);

    const soft404 = '<!doctype html><html><head><title>404 Not Found</title></head><body>PHP Warning mentioned in blog post</body></html>';
    assert.equal(looksLikeDebugLog(soft404, 'text/html'), false);
  });

  it('detects Apache/Nginx directory listings', () => {
    const listing = '<html><head><title>Index of /wp-content/uploads/</title></head><body><h1>Index of /wp-content/uploads/</h1><a href="../">Parent Directory</a></body></html>';
    assert.equal(looksLikeDirectoryListing(listing), true);
    assert.equal(looksLikeDirectoryListing('<html><body><h1>Normal Gallery</h1></body></html>'), false);
  });

  it('reports findings via mocked fetchFn and tracks probe failures honestly', async () => {
    const mockFetch = async (url) => {
      if (url.endsWith('/wp-content/debug.log')) {
        return {
          url,
          status: 200,
          headers: { 'content-type': 'text/plain' },
          body: '[28-Dec-2026 10:00:00 UTC] PHP Fatal error: Uncaught Error in /srv/app/test.php:10',
        };
      }
      if (url.endsWith('/uploads/')) {
        return {
          url,
          status: 200,
          headers: { 'content-type': 'text/html' },
          body: '<html><head><title>Index of /uploads/</title></head><body><h1>Index of /uploads/</h1></body></html>',
        };
      }
      if (url.endsWith('/debug.log')) {
        throw new Error('Request timed out');
      }
      return { url, status: 404, headers: {}, body: '' };
    };

    const result = await checkExposures('https://example.com/blog', { fetchFn: mockFetch });
    const ruleIds = new Set(result.findings.map((f) => f.ruleId));
    assert.ok(ruleIds.has('exposed-debug-log'));
    assert.ok(ruleIds.has('exposed-directory-listing'));
    assert.equal(result.couldNotCheck.length, 1);
    assert.match(result.couldNotCheck[0], /\/debug\.log/);
  });
});
