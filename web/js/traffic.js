// The traffic tab: speeds and connections from mihomo's controller, polled every 2 seconds while
// the tab is open; mihomo's recent log; closing all connections.

import { api } from './api.js';
import { defineActions, el, report } from './dom.js';
import { esc, humanBytes } from './format.js';

let timer = null;
let previous = null;             // totals and time of the previous poll, for the speeds

async function poll() {
  const r = await api('GET', '/api/traffic');
  if (!r.ok) return;
  const now = Date.now();
  if (!r.running) {
    el('traffic-hint').textContent = 'mihomo 未运行或 clash API 不可用。';
    return;
  }
  el('traffic-hint').textContent = '数据每 2 秒刷新。';
  if (previous) {
    const seconds = (now - previous.time) / 1000 || 1;
    // Never below zero: restarting mihomo resets its totals.
    el('sp-up').textContent = humanBytes(Math.max(0, r.up_total - previous.up) / seconds);
    el('sp-down').textContent = humanBytes(Math.max(0, r.down_total - previous.down) / seconds);
  }
  previous = { up: r.up_total, down: r.down_total, time: now };
  el('sp-count').textContent = r.count;
  el('sp-upt').textContent = humanBytes(r.up_total);
  el('sp-downt').textContent = humanBytes(r.down_total);
  el('conn-body').innerHTML = (r.conns || []).map((c) => `<tr>
    <td>${esc(c.host || c.dest)}</td><td>${esc(c.rule || '')}${c.chain ? ' · ' + esc(c.chain) : ''}</td>
    <td>${esc(c.net)}</td><td>${humanBytes(c.up)}</td><td>${humanBytes(c.down)}</td></tr>`).join('')
    || '<tr><td colspan="5" class="muted">暂无活动连接</td></tr>';
}

/** Starts polling; the speeds appear from the second poll on. */
export function start() {
  stop();
  previous = null;
  poll();
  timer = setInterval(poll, 2000);
}

export function stop() {
  clearInterval(timer);
  timer = null;
}

async function showLogs() {
  const r = await api('GET', '/api/logs');
  el('log-box').textContent = r.logs || r.error || '（无）';
}

async function closeAll() {
  if (!confirm('断开当前全部连接？')) return;
  const r = await api('POST', '/api/connections/close');
  report(r, '已断开');
  poll();
}

export function init() {
  defineActions({ 'logs-show': showLogs, 'connections-close': closeAll });
}
