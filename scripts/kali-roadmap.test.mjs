import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { chapters } from '../src/data/kali/course.ts';
import labs from '../src/data/kali/labs.json' with { type: 'json' };
import roadmap from '../src/data/kali/roadmap.json' with { type: 'json' };

const {days, questions} = roadmap;

test('30 ordered days with a goal, time, exercise and completion criterion', () => {
  assert.deepEqual(days.map(d => d.day), Array.from({length:30},(_,i) => i+1));
  assert.equal(new Set(days.map(d => d.title)).size,30);
  for (const day of days) {
    for (const key of ['topic','title','goal','exercise','check']) assert.ok(day[key]?.trim(),key);
    assert.ok(Number.isInteger(day.minutes) && day.minutes>0);
    assert.ok(day.links.length && day.links.length===new Set(day.links).size);
  }
});
test('all references have published chapters and all 15 labs have a place in the plan', () => {
  const links = new Set(days.flatMap(d => d.links));
  for (const ref of links) {
    const [slug,anchor] = ref.split('#');
    assert.ok(chapters.some(c => c.slug === slug),ref);
    if (!anchor) continue;
    if (slug==='practical-labs') {
      assert.ok(anchor==='lab-plan' || labs.some(lab => anchor==='lab-'+lab.id),ref);
    } else {
      const file = ['virtualbox','vmware'].includes(slug) ? 'src/data/kali/planner.html'
        : slug==='linux-commands' ? 'src/components/CommandReference.astro'
        : 'src/data/kali/'+slug+'.html';
      assert.ok(readFileSync(new URL('../'+file,import.meta.url),'utf8').includes('id="'+anchor+'"'),ref);
    }
  }
  for(const lab of labs) assert.ok(links.has('practical-labs#lab-'+lab.id),lab.id);
});
test('the final assessment has five distinct questions with valid answers and explanations', () => {
  assert.equal(questions.length,5);
  assert.equal(new Set(questions.map(q => q.prompt)).size,5);
  for (const q of questions) {
    assert.equal(new Set(q.options).size,3);
    assert.ok(Number.isInteger(q.answer) && q.options[q.answer] && q.why.trim());
  }
});
