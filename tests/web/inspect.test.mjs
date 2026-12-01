// How the tools tab shows the config diff and the rule tester's answer (web/js/inspect.js).

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { diffClass, diffLines, ruleSummary, stepLook } from '../../web/js/inspect.js';

test('each line of a unified diff gets the class of what it says', () => {
  assert.equal(diffClass('--- config.yaml on disk'), 'diff-head');
  assert.equal(diffClass('+++ config.yaml after applying'), 'diff-head');
  assert.equal(diffClass('@@ -1,3 +1,4 @@'), 'diff-hunk');
  assert.equal(diffClass('+  - "MATCH,PROXY"'), 'diff-add');
  assert.equal(diffClass('-secret: "******"'), 'diff-del');
  assert.equal(diffClass(' mode: rule'), 'diff-same');
  assert.deepEqual(diffLines('--- a\n+++ b\n@@ -1 +1 @@\n-x\n+y\n'),
    [['diff-head', '--- a'], ['diff-head', '+++ b'], ['diff-hunk', '@@ -1 +1 @@'], ['diff-del', '-x'], ['diff-add', '+y']]);
  assert.deepEqual(diffLines(''), []);
  assert.deepEqual(diffLines(undefined), []);
});

test('a step of the rule tester is shown by its result', () => {
  assert.deepEqual(stepLook('match'), ['ok', 'check', '命中']);
  assert.deepEqual(stepLook('no match'), ['skip', 'dash', '未命中']);
  assert.deepEqual(stepLook('passed'), ['skip', 'dash', '跳过']);
  assert.deepEqual(stepLook('not evaluated'), ['warn', 'alert', '未评估']);
  assert.deepEqual(stepLook('something else'), ['warn', 'alert', 'something else']);
});

test('the summary names the rule that matches first, its policy and the exit', () => {
  const steps = [{ line: 'DOMAIN-SUFFIX,cn,DIRECT', result: 'no match' }, { line: 'MATCH,PROXY', result: 'match' }];
  assert.equal(ruleSummary({ steps, match: { line: 'MATCH,PROXY', policy: 'PROXY', exit: 'tokyo' } }),
    '最先命中 MATCH,PROXY，策略 PROXY（当前出口 tokyo）');
  assert.equal(ruleSummary({ steps: [], match: null }), '没有规则命中，mihomo 将直连（DIRECT）');
  assert.equal(ruleSummary({ steps: [{ line: 'GEOIP,CN,DIRECT', result: 'not evaluated' }],
    match: { line: 'MATCH,DIRECT', policy: 'DIRECT', exit: '' } }),
  '最先命中 MATCH,DIRECT，策略 DIRECT；前面有未评估的规则，它可能先命中');
});
