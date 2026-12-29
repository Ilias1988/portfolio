import test from 'node:test';
import assert from 'node:assert/strict';
import groups from '../src/data/kali/shortcuts.json' with {type:'json'};

const rows = groups.flatMap(group => group.items);

test('All eight shortcut categories explain their scope and link to sources', () => {
  assert.deepEqual(groups.map(group => group.id),
    ['desktop','terminal','shell','thunar','windows','spaces','vbox','vmware']);
  for (const {title,mode,tip,sources,items} of groups) {
    assert.ok(title && tip && items.length && sources.length);
    assert.ok(['profile','default'].includes(mode));
    for (const {url,title} of sources) {
      assert.equal(new URL(url).protocol,'https:');
      assert.ok(title);
    }
  }
});

test('Favorites have unique IDs and key badges have no missing or duplicate keys', () => {
  assert.equal(new Set(rows.map(row => row.id)).size,rows.length);
  for (const {id,action,keys,note} of rows) {
    assert.match(id,/^[a-z]+(-[a-z]+)+$/);
    assert.ok(action.trim() && note.trim());
    const parts = keys.split('+');
    assert.ok(parts.every(key => key && key === key.trim()));
    assert.equal(new Set(parts).size,parts.length);
  }
});

test('Shared key combinations retain distinct actions and contexts', () => {
  const ids = chord => rows.filter(row => row.keys === chord).map(row => row.id);
  assert.deepEqual(ids('Ctrl+U'),['shell-bash-cut','shell-zsh-cut']);
  assert.deepEqual(ids('Ctrl+L'),['shell-clear','thunar-location']);
  assert.deepEqual(ids('Ctrl+Alt+Right'),['spaces-right','vmware-next']);
  assert.deepEqual(ids('Ctrl+C'),['terminal-interrupt']);
  assert.deepEqual(ids('Ctrl+Shift+C'),['terminal-copy']);
  assert.ok(groups.find(group => group.id === 'vbox').items.every(item => item.keys.startsWith('Host')));
});
