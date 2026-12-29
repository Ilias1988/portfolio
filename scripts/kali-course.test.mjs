// Run after a local Astro build. This test never submits URLs or uses the network.
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';

const site = 'https://ilias1988.me';
const hub = '/guides/kali-linux-tools-encyclopedia/';
const file = path => new URL('../dist' + path + (path.endsWith('/') ? 'index.html' : ''), import.meta.url);
const read = path => readFileSync(file(path), 'utf8');
const schemas = html => Array.from(
  html.matchAll(/<script\b[^>]*type="application\/ld\+json"[^>]*>([\s\S]*?)<\/script>/g),
  match => JSON.parse(match[1])
);

test('Kali hub and chapters in the local build', async t => {
  assert.ok(existsSync(file(hub)), 'Run astro build before checking the course');
  const index = read(hub);
  const sitemap = read('/sitemap-guides.xml');
  const course = schemas(index).find(x => x['@type'] === 'Course');
  assert.equal(course.hasPart.length, 20);
  const urls = course.hasPart.map(c => c.url);
  assert.equal(new Set(urls).size, 20);
  const cards = [...index.matchAll(/<a\b[^>]*\bdata-lesson="([^"]+)"[^>]*>/g)];
  assert.deepEqual(cards.map(m => site + hub + m[1] + '/'), urls);
  const steps = cards.map(m => m[0].match(/\bdata-step="([^"]*)"/)?.[1]).filter(Boolean);
  assert.equal(new Set(steps).size, 18);
  assert.equal(steps.filter(s => s === 'vm').length, 2);
  const titles = new Set();
  const descriptions = new Set();
  const fragments = new Map();

  for (const url of [site + hub, ...urls]) {
    await t.test(url, () => {
      assert.ok(url.startsWith(site + hub));
      const html = read(new URL(url).pathname);
      assert.equal(html.match(/<h1\b/g)?.length, 1);
      const title = html.match(/<title>(.+?)<\/title>/)?.[1];
      const description = html.match(/<meta name="description" content="([^"]+)"/)?.[1];
      assert.ok(title && !titles.has(title));
      assert.ok(description && !descriptions.has(description));
      titles.add(title);
      descriptions.add(description);
      assert.ok(html.includes('<link rel="canonical" href="' + url + '"'));
      assert.ok(html.includes('<meta property="og:url" content="' + url + '"'));
      assert.equal(sitemap.split('<loc>' + url + '</loc>').length, 2);
      const image = html.match(/<meta property="og:image" content="([^"]+)"/)?.[1];
      assert.ok(image?.startsWith(site + '/images/') && existsSync(file(new URL(image).pathname)));
      assert.ok(html.includes('<meta name="twitter:image" content="' + image + '"'));
      assert.match(html, /<meta property="og:image:alt" content="[^"]+"/);
      const data = schemas(html);
      const crumbs = data.find(x => x['@type'] === 'BreadcrumbList');
      assert.equal(crumbs.itemListElement.at(-1).item, url);
      if (url !== site + hub) {
        const article = data.find(x => x['@type'] === 'TechArticle');
        assert.equal(article.url, url);
        assert.equal(article.isPartOf['@id'], course['@id']);
        assert.equal(html.match(/data-lesson="/g)?.length, 20);
      }
      const main = html.match(/<main\b[^>]*>([\s\S]*?)<\/main>/)[1]
        .replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/g, '');
      const ids = [...main.matchAll(/\sid="([^"]+)"/g)].map(m => m[1]);
      assert.equal(new Set(ids).size, ids.length, 'Duplicate ID');
      for (const [, href] of main.matchAll(/<(?:a|img)\b[^>]*?\s(?:href|src)="([^"]+)"/g)) {
        const target = new URL(href, url);
        if (target.origin !== site) continue;
        const path = decodeURIComponent(target.pathname);
        assert.ok(existsSync(file(path)), href);
        if (!target.hash) continue;
        if (!fragments.has(path)) {
          fragments.set(path, new Set([...read(path).matchAll(/\sid="([^"]+)"/g)].map(m => m[1])));
        }
        assert.ok(fragments.get(path).has(decodeURIComponent(target.hash.slice(1))), href);
      }
    });
  }
});
