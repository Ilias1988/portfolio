import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { resolve, sep } from 'node:path';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

export const SITE = 'https://ilias1988.me';
const MANIFEST = '/indexnow-manifest.json';
const SNAPSHOT = '.indexnow-before.json';
const KEY_FILE = 'indexnow-key.txt';
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

export function validUrl(value) {
  const url = new URL(value);
  if (url.origin !== SITE || url.search || url.hash || url.username || url.password) throw new Error(`Invalid site URL: ${value}`);
  return url;
}

export function validateManifest(value) {
  if (value?.version !== 1 || typeof value.pages !== 'object' || value.pages === null || Array.isArray(value.pages)) throw new Error('Invalid IndexNow manifest');
  for (const [url, hash] of Object.entries(value.pages)) {
    validUrl(url);
    if (!/^[a-f0-9]{64}$/.test(hash)) throw new Error('Invalid page fingerprint');
  }
  return value;
}

export function changedUrls(before, after) {
  validateManifest(before);
  validateManifest(after);
  return [...new Set([...Object.keys(before.pages), ...Object.keys(after.pages)])]
    .filter(url => before.pages[url] !== after.pages[url]).sort();
}

function localPath(root, url) {
  const pathname = decodeURIComponent(validUrl(url).pathname);
  const file = resolve(root, `.${pathname}${pathname.endsWith('/') ? 'index.html' : ''}`);
  if (!file.startsWith(`${resolve(root)}${sep}`)) throw new Error('Path outside build directory');
  return file;
}

export async function buildManifest(root = 'dist') {
  const pages = {};
  const seen = new Set();
  async function visit(url) {
    if (seen.has(url)) return;
    seen.add(url);
    const xml = await readFile(localPath(root, url), 'utf8');
    const locations = [...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map(match => match[1].replace(/&amp;/g, '&'));
    if (xml.includes('<sitemapindex')) {
      for (const location of locations) await visit(location);
    } else {
      for (const location of locations) {
        const html = await readFile(localPath(root, location), 'utf8');
        if (/<meta\b[^>]*name=["']robots["'][^>]*content=["'][^"']*noindex/i.test(html)) continue;
        pages[location] = createHash('sha256').update(html).digest('hex');
      }
    }
  }
  await visit(`${SITE}/sitemap-index.xml`);
  if (!Object.keys(pages).length) throw new Error('Refusing to publish an empty manifest');
  const revision = process.env.GITHUB_SHA || execFileSync('git', ['rev-parse', 'HEAD'], {encoding:'utf8'}).trim();
  const manifest = {version:1, revision, pages:Object.fromEntries(Object.entries(pages).sort())};
  await mkdir(root, {recursive:true});
  await writeFile(resolve(root, MANIFEST.slice(1)), JSON.stringify(manifest, null, 2) + '\n');
  console.log(`IndexNow manifest: ${Object.keys(pages).length} public pages.`);
  return manifest;
}

async function request(url, options = {}, retryKeyVerification = false) {
  let error;
  for (let attempt = 0; attempt < 6; attempt++) {
    try {
      const response = await fetch(url, {...options, redirect:'error', signal:AbortSignal.timeout(20000), headers:{'Cache-Control':'no-cache', ...options.headers}});
      if (response.status !== 429 && response.status < 500 && !(retryKeyVerification && response.status === 403)) return response;
      error = new Error(`HTTP ${response.status} from ${url}`);
    } catch (caught) { error = caught; }
    if (attempt < 5) await pause(retryKeyVerification ? 15000 : Math.min(2000 * 2 ** attempt, 15000));
  }
  throw error;
}

async function liveManifest(allowMissing = false) {
  const response = await request(`${SITE}${MANIFEST}?run=${Date.now()}`);
  if (allowMissing && response.status === 404) return {version:1, pages:{}};
  if (!response.ok) throw new Error(`Cannot read live manifest: HTTP ${response.status}`);
  return validateManifest(await response.json());
}

async function snapshot() {
  await writeFile(SNAPSHOT, JSON.stringify(await liveManifest(true)));
  console.log('Saved the previously deployed page fingerprints.');
}

async function notify() {
  const before = validateManifest(JSON.parse(await readFile(SNAPSHOT, 'utf8')));
  let after;
  for (let attempt = 0; attempt < 6; attempt++) {
    after = await liveManifest();
    if (!process.env.GITHUB_SHA || after.revision === process.env.GITHUB_SHA) break;
    if (attempt === 5) throw new Error('The expected deployment is not live yet; no URLs submitted.');
    await pause(5000);
  }
  const changed = changedUrls(before, after);
  const urls = process.env.INDEXNOW_RESUBMIT_ALL === 'true'
    ? [...new Set([...changed, ...Object.keys(after.pages)])].sort()
    : changed;
  if (!urls.length) { console.log('No changed public pages; no IndexNow request needed.'); return; }
  const key = (await readFile(`public/${KEY_FILE}`, 'utf8')).trim();
  if (!/^[a-zA-Z0-9-]{8,128}$/.test(key)) throw new Error('Invalid IndexNow key');
  const keyResponse = await request(`${SITE}/${KEY_FILE}`);
  if (!keyResponse.ok || (await keyResponse.text()).trim() !== key) throw new Error('Published IndexNow key does not match');
  for (let offset = 0; offset < urls.length; offset += 10000) {
    const batch = urls.slice(offset, offset + 10000);
    const response = await request('https://api.indexnow.org/indexnow', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({host:new URL(SITE).host, key, keyLocation:`${SITE}/${KEY_FILE}`, urlList:batch}),
    }, true);
    if (![200,202].includes(response.status)) throw new Error(`IndexNow rejected submission: HTTP ${response.status}`);
    const message = `IndexNow accepted ${batch.length} new, updated or removed URLs (HTTP ${response.status}).`;
    console.log(message);
    if (process.env.GITHUB_STEP_SUMMARY) await writeFile(process.env.GITHUB_STEP_SUMMARY, `${message}\n\nAcceptance is not a guarantee of indexing.\n`, {flag:'a'});
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const actions = {build:buildManifest, snapshot, notify};
  try {
    if (!actions[process.argv[2]]) throw new Error('Usage: node scripts/indexnow.mjs build|snapshot|notify');
    await actions[process.argv[2]]();
  } catch (error) {
    console.error(`::warning::IndexNow: ${error.message}`);
    process.exitCode = 1;
  }
}
