import test from 'node:test';
import assert from 'node:assert/strict';
import {changedUrls, validateManifest, SITE} from './indexnow.mjs';
const a = 'a'.repeat(64), b = 'b'.repeat(64);
const manifest = pages => ({version:1,pages});
test('new, updated and removed URLs are submitted; unchanged pages are skipped', () => {
  assert.deepEqual(changedUrls(manifest({[SITE+'/same/']:a,[SITE+'/edit/']:a,[SITE+'/removed/']:a}),manifest({[SITE+'/same/']:a,[SITE+'/edit/']:b,[SITE+'/new/']:a})),[SITE+'/edit/',SITE+'/new/',SITE+'/removed/']);
});
test('first deployment submits public URLs and unchanged redeployment submits none', () => {
  const current = manifest({[SITE+'/']:a});
  assert.deepEqual(changedUrls(manifest({}),current),[SITE+'/']);
  assert.deepEqual(changedUrls(current,current),[]);
});
test('foreign URLs, query URLs and malformed manifests are rejected', () => {
  for (const url of ['https://example.com/',SITE+'/?secret=x',SITE+'/#fragment']) assert.throws(() => validateManifest(manifest({[url]:a})));
  assert.throws(() => validateManifest({version:1,pages:[]}));
  assert.throws(() => validateManifest(manifest({[SITE+'/']:'invalid'})));
});
