// The traffic and expiry of a subscription, and the edited fields of a subscription's node.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { dayOf, editedFields, expired, usageText } from '../../web/js/subinfo.js';

const GB = 1024 ** 3;
const at = (year, month, day) => new Date(year, month - 1, day, 12).getTime();

test('the traffic used of the total, with its share, and the expiry', () => {
  const usage = { upload: GB, download: 4 * GB, total: 100 * GB, expire: at(2026, 12, 31) / 1000 };
  assert.equal(usageText(usage, at(2026, 6, 1)), '已用 5.00GB / 100.00GB（5%） · 2026-12-31 到期');
  assert.equal(expired(usage, at(2026, 6, 1)), false);
});

test('an expiry that has passed says so', () => {
  const usage = { expire: at(2026, 5, 31) / 1000 };
  assert.equal(usageText(usage, at(2026, 6, 1)), '已于 2026-05-31 到期');
  assert.equal(expired(usage, at(2026, 6, 1)), true);
});

test('without a total, the traffic used; without figures, nothing', () => {
  assert.equal(usageText({ download: 512 }), '已用 512B');
  assert.equal(usageText({}), '');
  assert.equal(usageText(undefined), '');
  assert.equal(expired(undefined), false);
});

test('a day in the browser\'s time zone', () => {
  assert.equal(dayOf(at(2026, 1, 2) / 1000), '2026-01-02');
});

test('the edited fields are named by the labels of the edit dialog', () => {
  const node = { type: 'vmess', local_edits: { name: 'HK-01', network: 'ws', skip_cert_verify: null, odd: 1 } };
  assert.deepEqual(editedFields(node), ['名称', '传输', '跳过证书校验', 'odd']);
  assert.deepEqual(editedFields({ type: 'hysteria2' }), []);
});
