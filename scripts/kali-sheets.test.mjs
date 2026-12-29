import test from 'node:test';
import assert from 'node:assert/strict';
import {sheets,setup} from '../src/data/kali/cheat-sheets.ts';
import {chapters} from '../src/data/kali/course.ts';
import commands from '../src/data/kali/commands.json' with {type:'json'};
import shortcuts from '../src/data/kali/shortcuts.json' with {type:'json'};

const entries = sheets.flatMap(group => group.entries);
test('Each sheet has its own topic, core content, practice check and course link', () => {
  assert.deepEqual(sheets.map(s => s.id),['navigation','files','text','permissions','packages','processes','services','networking','archives','bash','vm','troubleshooting','shortcuts']);
  for (const sheet of sheets) {
    assert.ok(sheet.tip && sheet.check && sheet.entries.some(row => row.core));
    assert.ok(chapters.some(chapter => chapter.slug === sheet.chapter));
    assert.ok(sheet.entries.every(row => row.label && row.note && row.id));
  }
});

test('Favorites map to unique keys and every source command and shortcut is available unchanged', () => {
  assert.equal(new Set(entries.map(row => row.kind + ':' + row.id)).size,entries.length);
  const actual = kind => new Map(entries.filter(row => row.kind === kind).map(row => [row.id,row.text]));
  assert.deepEqual(actual('command'),new Map(commands.map(row => [row.name,row.example])));
  assert.deepEqual(actual('shortcut'),new Map(shortcuts.flatMap(group => group.items.map(row => [row.id,row.keys]))));
});

test('File changes stay labeled and the affected sheets include a temporary workspace', () => {
  assert.match(setup,/mktemp -d .*&& cd -- "\$work" && printf .* > notes\.txt && pwd/);
  for (const cmd of commands.filter(row => row.effect==='Writes files')) {
    const sheet = sheets.find(group => group.entries.some(row => row.kind==='command' && row.id===cmd.name && row.effect===cmd.effect));
    assert.ok(sheet?.practice,cmd.name);
  }
  for(const entry of entries.filter(row => row.kind==='card')) {
    assert.doesNotMatch(entry.text,/\b(sudo|eval|rm|chmod|touch)\b/);
  }
});
