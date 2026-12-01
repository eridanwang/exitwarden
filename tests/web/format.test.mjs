// Escaping, sizes and speeds, latency figures, preset labels and icons.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { delayClass, delayText, esc, humanBytes } from '../../web/js/format.js';
import { ICON_NAMES, icon } from '../../web/js/icons.js';
import { presetLabel } from '../../web/js/presets.js';

test('esc escapes what could end an element or an attribute', () => {
  assert.equal(esc(`<b title="x">'&'</b>`), '&lt;b title=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/b&gt;');
  assert.equal(esc(null), '');
  assert.equal(esc(undefined), '');
  assert.equal(esc(0), '0');
  assert.equal(esc('节点 · 1'), '节点 · 1');
});

test('humanBytes keeps whole bytes below 1 KB and two decimals above', () => {
  assert.equal(humanBytes(0), '0B');
  assert.equal(humanBytes(undefined), '0B');
  assert.equal(humanBytes(1023), '1023B');
  assert.equal(humanBytes(1024), '1.00KB');
  assert.equal(humanBytes(1536), '1.50KB');
  assert.equal(humanBytes(5 * 1024 ** 3), '5.00GB');
  assert.equal(humanBytes(2048 * 1024 ** 4), '2048.00TB');
  // A speed is a byte count divided by seconds.
  assert.equal(humanBytes(123456 / 2.004), '60.16KB');
  assert.equal(humanBytes(511.7), '512B');
});

test('a latency figure says untested, timed out, or how fast', () => {
  assert.deepEqual([delayClass(undefined), delayText(undefined)], ['', '']);
  assert.deepEqual([delayClass(null), delayText(null)], ['bad', '超时']);
  assert.deepEqual([delayClass(0), delayText(0)], ['bad', '超时']);
  assert.deepEqual([delayClass(-1), delayText(-1)], ['bad', '超时']);
  assert.deepEqual([delayClass(299), delayText(299)], ['good', '299ms']);
  assert.deepEqual([delayClass(300), delayClass(799), delayClass(800)], ['mid', 'mid', 'bad']);
});

test('presets have the panel\'s own labels, and the backend\'s for an unknown key', () => {
  assert.deepEqual(presetLabel({ key: 'ads', name: 'Ad blocking', desc: 'x' }), { name: '广告拦截', desc: '拦截广告与追踪域名' });
  for (const key of ['ads', 'streaming', 'google', 'telegram', 'apple_cn', 'cn_direct']) {
    assert.match(presetLabel({ key }).name, /[\u4e00-\u9fff]/, key);
  }
  assert.deepEqual(presetLabel({ key: 'other', name: 'Other preset', desc: 'From the backend' }),
    { name: 'Other preset', desc: 'From the backend' });
  assert.deepEqual(presetLabel({ key: 'bare' }), { name: 'bare', desc: '' });
});

test('an icon refers to its symbol, and is hidden unless it has a label', () => {
  assert.equal(icon('check'),
    '<svg class="icon" aria-hidden="true" focusable="false"><use href="#i-check"></use></svg>');
  assert.equal(icon('cross', '失败 "x"'),
    '<svg class="icon" role="img" aria-label="失败 &quot;x&quot;" focusable="false"><use href="#i-cross"></use></svg>');
  assert.ok(ICON_NAMES.includes('shield') && ICON_NAMES.includes('warning'));
});
