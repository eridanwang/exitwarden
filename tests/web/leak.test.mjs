// What the leak block on the tools tab shows (web/js/leakformat.js).

import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  checkRows, clock, exitIpText, gateName, historyRows, pauseMinutes, pauseText,
} from '../../web/js/leakformat.js';

test('the module loads without a DOM', () => {
  assert.equal(typeof document, 'undefined');
});

test('a self-test result shows the counts and a row per check, escaped', () => {
  const html = checkRows({
    summary: { ok: 1, fail: 1 },
    checks: [{ key: 'ipv4', label: 'IPv4 goes into the TUN device', status: 'ok', detail: 'into Meta' },
      { key: 'dns', label: 'Names', status: 'fail', detail: 'a <b>real</b> address' }],
  });
  assert.match(html, /^<div class="st-summary">通过 1 · 警告 0 · 失败 1 · 跳过 0<\/div>/);
  assert.equal((html.match(/class="st-row /g) || []).length, 2);
  assert.match(html, /st-row fail.*aria-label="失败".*#i-cross/);
  assert.match(html, /a &lt;b&gt;real&lt;\/b&gt; address/);
});

test('gate states have their Chinese names', () => {
  assert.equal(gateName('open'), '放行');
  assert.equal(gateName('blocked'), '已断网');
  assert.equal(gateName('paused'), '已暂停');
  assert.equal(gateName('unknown'), '未知');
  assert.equal(gateName(''), '未知');
});

test('the history shows each change with its time, its states and its reason', () => {
  const at = new Date(2026, 10, 30, 9, 5, 7).getTime() / 1000;
  assert.equal(clock(at), '2026-11-30 09:05:07');
  const html = historyRows([{ time: at, from: 'blocked', to: 'open', reason: 'Exit node <a> answers' },
    { time: at, from: 'open', to: 'paused', reason: 'Paused for 30 minutes by the user' }]);
  assert.match(html, /st-row ok.*2026-11-30 09:05:07.*已断网 → 放行：Exit node &lt;a&gt; answers/);
  assert.match(html, /st-row warn.*放行 → 已暂停/);
  assert.match(historyRows([]), /还没有闸门变化记录/);
});

test('the pause and the last exit IP are one line each', () => {
  const at = new Date(2026, 10, 30, 14, 35, 0).getTime() / 1000;
  assert.equal(pauseText(at), '已暂停，至 14:35 自动恢复');
  assert.equal(pauseText(null), '未暂停');
  assert.equal(exitIpText({ ip: '203.0.113.7', checked: at }), ' · 最近出口 IP：203.0.113.7（11-30 14:35）');
  assert.equal(exitIpText({}), '');
});

test('a pause lasts whole minutes from 1 to 1440', () => {
  assert.equal(pauseMinutes(' 30 '), 30);
  assert.equal(pauseMinutes('1440'), 1440);
  for (const bad of ['0', '1441', '2.5', '', 'abc', '-3']) assert.equal(pauseMinutes(bad), null, bad);
});
