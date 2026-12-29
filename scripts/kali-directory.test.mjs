import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import tools from '../src/data/kali/tools.json' with { type: 'json' };

test('the original ordered project names and external URLs are unchanged', () => {
  const links = tools.map(({name, url}) => ({name, url}));
  assert.equal(links.length, 780);
  assert.equal(new Set(links.map(t => t.name)).size, links.length);
  assert.equal(new Set(links.map(t => t.url)).size, links.length);
  // Snapshot of the chapter before its HTML list was migrated to JSON.
  assert.equal(createHash('sha256').update(JSON.stringify(links)).digest('hex'),
    '65ebbce06dbf40b36f81b401b37dda7028c601f14410bce8cd3e6e1d42db7d85');
});

test('labels have a description and beginner picks have a practice task', () => {
  for (const tool of tools) {
    assert.equal(Boolean(tool.description?.trim()), Boolean(tool.category), tool.name);
    if (tool.ui) assert.ok(tool.description && ['CLI','TUI','GUI'].includes(tool.ui), tool.name);
    if (tool.beginner !== undefined) assert.ok(tool.description && tool.beginner.trim(), tool.name);
  }
});
