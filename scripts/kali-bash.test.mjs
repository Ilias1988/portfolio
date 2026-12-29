import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { hubId } from '../src/data/kali/course.ts';
import lessons from '../src/data/kali/bash-lessons.json' with {type:'json'};

const folder = 'public/downloads/guides/' + hubId + '/bash/';
const source = slug => readFileSync(folder + slug + '.sh', 'utf8');

test('Each Bash lesson has one matching download with Linux line endings', () => {
  const ids = lessons.map(lesson => lesson.slug);
  assert.deepEqual(ids, ['greeting','system-summary','disk-report','organize','backup','filter-log']);
  assert.deepEqual(readdirSync(folder).filter(name => name.endsWith('.sh')).sort(), ids.map(id => id+'.sh').sort());
  for (const id of ids) {
    const text = source(id);
    assert.ok(text.startsWith('#!/usr/bin/env bash\n') && text.endsWith('\n'), id);
    assert.ok(!text.includes('\r'), id);
  }
});

test('Lessons include a code walkthrough, exercise, expected outcome and calibrated quiz', () => {
  for (const {title,topic,minutes,goal,points,expected,exercise,solution,quiz} of lessons) {
    assert.ok(title && topic && minutes > 0 && goal && points.length >= 3 && expected && exercise && solution);
    for (const text of [...points,expected,exercise,solution]) assert.equal(text.split('`').length % 2,1,text);
    assert.ok(quiz.question && quiz.reason && quiz.choices[quiz.correct]);
    assert.equal(new Set(quiz.choices).size,3);
  }
});

test('Only the organizer and backup write practice files and both guard the working directory', () => {
  assert.deepEqual(lessons.filter(item => item.effect).map(item => item.slug),['organize','backup']);
  for (const {slug,effect} of lessons) {
    const text = source(slug);
    assert.doesNotMatch(text,/\b(sudo|eval|rm|curl|wget|chmod)\b/);
    if (effect) {
      assert.match(text,/work=\$\(mktemp -d \/tmp\/kali-\w+\.X+\) \|\| exit 1/);
      assert.match(text,/cd -- "\$work" \|\| exit 1\nmkdir /);
    } else {
      assert.doesNotMatch(text,/\b(mkdir|mv|cp|tar|touch)\b|>(?!&2)/);
    }
  }
});
