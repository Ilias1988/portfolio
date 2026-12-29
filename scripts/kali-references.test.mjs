import test from 'node:test';
import assert from 'node:assert/strict';
import groups from '../src/data/kali/references.json' with { type: 'json' };
import { chapters } from '../src/data/kali/course.ts';

const items = groups.flatMap(group => group.items);
test('Each reference topic has a unique ID and a related course lesson', () => {
  assert.equal(new Set(groups.map(group => group.id)).size, groups.length);
  for (const {id, topic, items, lesson} of groups) {
    assert.match(id, /^[a-z]+(?:-[a-z]+)*$/);
    assert.ok(topic.trim() && items.length);
    assert.ok(chapters.some(chapter => chapter.slug === lesson.split('#')[0]), lesson);
  }
});

test('Reading list keys are unique HTTPS URLs and each entry explains its use', () => {
  assert.equal(new Set(items.map(item => item.url)).size, items.length);
  for (const {title,kind,note,url} of items) {
    assert.equal(new URL(url).protocol, 'https:', url);
    assert.ok(title.trim() && note.trim() && kind.trim(), url);
  }
});

test('The library covers the course platforms, manuals, standards and free study material', () => {
  for (const fragment of ['kali.org/docs/', 'kali.org/tools/', 'debian.org/doc/', 'coreutils/', 'bashref.html',
    'man7.org/linux/man-pages/', 'docs.xfce.org/', 'oracle.com/en/virtualization/virtualbox/',
    'broadcom.com/us/en/vmware-cis/', 'networkmanager.dev/', 'docs.python.org/3/', 'rfc1918', 'rfc4632', 'rfc3021']) {
    assert.ok(items.some(item => item.url.includes(fragment)), fragment);
  }
  const free = groups.find(group => group.id === 'free-learning');
  for (const format of ['Book','Tutorial']) assert.ok(free.items.some(item => item.kind === format));
});
