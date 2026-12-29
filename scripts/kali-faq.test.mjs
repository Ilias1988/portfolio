import test from 'node:test';
import assert from 'node:assert/strict';
import groups from '../src/data/kali/faq.json' with {type:'json'};
import { chapters } from '../src/data/kali/course.ts';
import labs from '../src/data/kali/labs.json' with {type:'json'};

const entries = groups.flatMap(group => group.items);
test('FAQ questions have unique links, diagnostic steps and a way to verify the result', () => {
  assert.equal(new Set(groups.map(g => g.category)).size,groups.length);
  assert.ok(entries.length >= 30 && entries.length <= 50);
  assert.equal(new Set(entries.map(q => q.id)).size,entries.length);
  assert.equal(new Set(entries.map(q => q.question)).size,entries.length);
  for (const q of entries) {
    assert.match(q.id,/^[a-z][a-z-]+$/);
    for (const key of ['question','inspect','action','verify','keywords']) assert.ok(q[key].trim(),q.id);
    assert.ok(q.references.length);
    for (const {url,name} of q.references) {
      assert.equal(new URL(url).protocol,'https:');
      assert.ok(name.trim());
    }
  }
});
test('related chapters and labs exist', () => {
  for (const q of entries) {
    const [slug,anchor] = q.lesson.split('#');
    assert.ok(chapters.some(c => c.slug === slug),q.lesson);
    if (slug === 'practical-labs') assert.ok(labs.some(l => 'lab-'+l.id === anchor),q.lesson);
  }
});
test('FAQ commands avoid privilege changes and live package transactions', () => {
  for (const q of entries) {
    if (!q.command) continue;
    assert.doesNotMatch(q.command,/\b(sudo|su|rm|chmod|chown|shutdown|reboot|upgrade-system)\b/);
    for (const line of q.command.split('\n')) {
      if (/^apt(-get)? /.test(line)) assert.match(line,/^apt-get -s /);
      if (line.startsWith('systemctl ')) assert.match(line,/^systemctl (--no-pager status |--failed )/);
    }
  }
});
