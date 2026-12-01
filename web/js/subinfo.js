// What the panel says about subscriptions: the traffic and expiry figures that a provider sends
// (a subscription's usage), and the fields of a subscription's node that the user has edited.
// Pure functions; importing this module touches nothing.

import { humanBytes } from './format.js';
import { FIELDS_BY_TYPE } from './nodefields.js';

/** A Unix time in seconds as the day it falls on, YYYY-MM-DD, in the browser's time zone. */
export function dayOf(seconds) {
  const d = new Date(seconds * 1000);
  const two = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
}

/** Whether the subscription has expired at `now` (milliseconds); false without an expiry. */
export function expired(usage, now = Date.now()) {
  return Boolean(usage && usage.expire && usage.expire * 1000 <= now);
}

/**
 * The subscription card's line for the figures: the traffic used of the total with its share,
 * and the expiry; '' when the provider sent none. `now` is in milliseconds.
 */
export function usageText(usage, now = Date.now()) {
  if (!usage || typeof usage !== 'object') return '';
  const parts = [];
  const used = (Number(usage.upload) || 0) + (Number(usage.download) || 0);
  const total = Number(usage.total) || 0;
  if (total > 0) {
    parts.push(`已用 ${humanBytes(used)} / ${humanBytes(total)}（${Math.round((used / total) * 100)}%）`);
  } else if ('upload' in usage || 'download' in usage) {
    parts.push(`已用 ${humanBytes(used)}`);
  }
  if (usage.expire) {
    parts.push(expired(usage, now) ? `已于 ${dayOf(usage.expire)} 到期` : `${dayOf(usage.expire)} 到期`);
  }
  return parts.join(' · ');
}

// The switches of the edit dialog, by node field; the text fields have their labels in
// FIELDS_BY_TYPE.
const SWITCH_LABELS = {
  skip_cert_verify: '跳过证书校验', tls: 'TLS', udp: 'UDP 中继', fast_open: 'fast-open',
  dialer_proxy: '前置代理',
};

/**
 * The fields of a subscription's node that the user has edited, named as the edit dialog names
 * them.
 */
export function editedFields(node) {
  const labels = { ...SWITCH_LABELS };
  for (const [key, label] of FIELDS_BY_TYPE[node.type] || FIELDS_BY_TYPE.hysteria2) {
    labels[key] = label.split('(')[0];
  }
  return Object.keys(node.local_edits || {}).map((key) => labels[key] || key);
}
