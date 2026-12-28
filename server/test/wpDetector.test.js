import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  detectWordPress,
  detectWordPressBase,
  extractWordPressSignals,
  parsePluginReadmeVersion,
  parseThemeStyleVersion,
} from '../src/scanner/wpDetector.js';
import { collectSameSiteCandidates } from '../src/scanner/relatedPages.js';

describe('wpDetector - signal extraction and version parsing', () => {
  it('returns isWordPress=false for plain non-WordPress HTML', () => {
    const res = extractWordPressSignals({
      html: '<html><head><title>React App</title></head><body><div id="root"></div></body></html>',
      headers: {},
      finalUrl: 'https://app.example/',
    });
    assert.equal(res.isWordPress, false);
    assert.equal(res.plugins.length, 0);
    assert.equal(res.themes.length, 0);
  });

  it('detects WordPress generator, plugin slugs, theme slugs, and asset hints', () => {
    const html = `
      <html>
        <head>
          <meta name="generator" content="WordPress 6.4.2" />
          <link rel="https://api.w.org/" href="https://blog.example/wp-json/" />
          <link rel="stylesheet" href="/wp-content/themes/twentytwentyone/style.css?ver=1.9" />
          <script src="/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.3.0"></script>
          <script src="/wp-content/plugins/elementor/assets/js/frontend.js?ver=6.4.2"></script>
        </head>
        <body>Hello WP</body>
      </html>
    `;
    const res = extractWordPressSignals({
      html,
      headers: {},
      finalUrl: 'https://blog.example/',
    });
    assert.equal(res.isWordPress, true);
    assert.equal(res.coreVersion, '6.4.2');
    assert.equal(res.coreVersionSource, 'meta generator tag');
    assert.deepEqual(
      res.plugins.map((p) => p.slug).sort(),
      ['contact-form-7', 'elementor']
    );
    assert.deepEqual(res.themes.map((t) => t.slug), ['twentytwentyone']);
  });

  it('parses plugin readme.txt Stable tag and theme style.css Version', () => {
    const readme = '=== Contact Form 7 ===\nContributors: takayukister\nRequires at least: 6.2\nStable tag: 5.9.8\nLicense: GPLv2\n';
    assert.equal(parsePluginReadmeVersion(readme), '5.9.8');

    const readmeTrunk = '=== Demo ===\nStable tag: trunk\nVersion: 2.1.0\n';
    assert.equal(parsePluginReadmeVersion(readmeTrunk), '2.1.0');

    const styleCss = '/*\nTheme Name: Twenty Twenty-One\nVersion: 2.3\n*/\nbody { color: #000; }';
    assert.equal(parseThemeStyleVersion(styleCss), '2.3');
  });

  it('probes readme.txt and style.css and ignores ?ver= equal to WP coreVersion', async () => {
    const html = `
      <html>
        <head>
          <meta name="generator" content="WordPress 6.4.2" />
          <script src="/wp-content/plugins/contact-form-7/js/app.js?ver=6.4.2"></script>
          <script src="/wp-content/plugins/hidden-plugin/js/app.js?ver=6.4.2"></script>
          <link rel="stylesheet" href="/wp-content/themes/mytheme/main.css" />
        </head>
      </html>
    `;

    const mockFetch = async (url) => {
      if (url.endsWith('/contact-form-7/readme.txt')) {
        return { status: 200, body: 'Stable tag: 5.3.1\n' };
      }
      if (url.endsWith('/mytheme/style.css')) {
        return { status: 200, body: '/*\nTheme Name: MyTheme\nVersion: 1.4.2\n*/' };
      }
      return { status: 404, body: '' };
    };

    const info = await detectWordPress({
      html,
      headers: {},
      finalUrl: 'https://blog.example/',
      fetchFn: mockFetch,
    });

    const cf7 = info.plugins.find((p) => p.slug === 'contact-form-7');
    assert.equal(cf7.version, '5.3.1');
    assert.equal(cf7.versionSource, 'readme.txt');

    // hidden-plugin only had ?ver=6.4.2 matching coreVersion — must remain unknown!
    const hidden = info.plugins.find((p) => p.slug === 'hidden-plugin');
    assert.equal(hidden.version, null);

    const theme = info.themes.find((t) => t.slug === 'mytheme');
    assert.equal(theme.version, '1.4.2');
    assert.equal(theme.versionSource, 'style.css');
  });

  it('uses a subdirectory WordPress base such as /blog for version probes', async () => {
    const html = `
      <html><head>
        <link rel="https://api.w.org/" href="https://shop.example/blog/wp-json/" />
        <link rel="stylesheet" href="https://shop.example/blog/wp-content/themes/kriti/style.css" />
      </head><body>Blog</body></html>
    `;
    assert.equal(
      detectWordPressBase(html, 'https://shop.example/blog/'),
      'https://shop.example/blog'
    );

    const probed = [];
    const info = await detectWordPress({
      html,
      headers: {},
      finalUrl: 'https://shop.example/blog/',
      fetchFn: async (url) => {
        probed.push(url);
        if (url.endsWith('/blog/wp-content/themes/kriti/style.css')) {
          return { status: 200, body: '/*\nTheme Name: Kriti\nVersion: 2.1.0\n*/' };
        }
        return { status: 404, body: '' };
      },
    });

    assert.equal(info.isWordPress, true);
    assert.equal(info.wordpressBase, 'https://shop.example/blog');
    assert.ok(probed.some((url) => url.includes('/blog/wp-content/themes/kriti/style.css')));
    assert.equal(info.themes.find((t) => t.slug === 'kriti')?.version, '2.1.0');
  });

  it('discovers plugins from public wp-json namespaces when asset URLs are hidden', async () => {
    const html = `
      <html><head>
        <link rel="https://api.w.org/" href="https://shop.example/blog/wp-json/" />
        <link rel="stylesheet" href="https://shop.example/blog/wp-content/themes/kriti/style.css" />
      </head><body>Blog</body></html>
    `;
    const info = await detectWordPress({
      html,
      headers: {},
      finalUrl: 'https://shop.example/blog/',
      fetchFn: async (url) => {
        if (url.endsWith('/blog/wp-json/')) {
          return {
            status: 200,
            body: JSON.stringify({ namespaces: ['wp/v2', 'contact-form-7/v1', 'yoast/v1', 'litespeed/v1'] }),
          };
        }
        return { status: 404, body: '' };
      },
    });
    const slugs = info.plugins.map((plugin) => plugin.slug).sort();
    assert.deepEqual(slugs, ['contact-form-7', 'litespeed-cache', 'wordpress-seo']);
  });

  it('collects /blog as a same-site WordPress candidate from homepage links', () => {
    const urls = collectSameSiteCandidates(
      '<a href="https://shop.example/blog">Blog</a><a href="https://other.example/blog">Offsite</a>',
      'https://shop.example/'
    );
    assert.ok(urls.some((url) => url === 'https://shop.example/blog/'));
    assert.ok(!urls.some((url) => url.includes('other.example')));
  });
});
