import test from 'node:test';
import assert from 'node:assert/strict';
import labs from '../src/data/kali/labs.json' with {type:'json'};

test('every lab has a stable target, teaching notes and a three-choice check', () => {
  assert.equal(labs.length, 15);
  assert.equal(new Set(labs.map(lab => lab.id)).size, labs.length);
  for (const lab of labs) {
    assert.match(lab.id, /^[a-z-]+$/);
    for (const key of ['title','level','mode','goal','needs','instructions','command','expected','why','verify','hint','question','reason']) {
      assert.ok(lab[key].trim(), lab.id + ' ' + key);
    }
    assert.ok(Number.isInteger(lab.minutes) && lab.minutes > 0);
    assert.equal(new Set(lab.options).size, 3);
    assert.ok(Number.isInteger(lab.answer) && lab.options[lab.answer]);
  }
});

test('file exercises use isolated workspaces and the snapshot has recovery instructions', () => {
  for (const lab of labs) {
    if (lab.mode === 'Temporary files') {
      assert.ok(lab.command.startsWith('(\n  lab=$(mktemp -d) || exit 1\n  cd -- "$lab" || exit 1\n'));
      assert.ok(lab.command.endsWith('\n)'));
    }
    assert.doesNotMatch(lab.command, /\b(sudo|su|rm|shutdown|reboot)\b/);
  }
  const snapshot = labs.find(l => l.id === 'snapshot');
  assert.equal(snapshot.steps.length, 3);
  assert.match(snapshot.command, /mktemp -d "\$HOME\//);
});
