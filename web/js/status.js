// The status bar: mihomo, the exit IP, the kill switch and the host's conflict warnings; and the
// button that applies the config.

import { api } from './api.js';
import { defineActions, el, toast } from './dom.js';
import { esc } from './format.js';
import { icon } from './icons.js';

/** Fetches /api/status and shows it in the status bar and the warning banner. */
export async function refreshStatus() {
  const s = await api('GET', '/api/status');
  const pill = el('st-mihomo');
  if (!s.ok || !pill) return;              // the status bar is gone once uninstalling has begun
  const active = (s.mihomo && s.mihomo.active) || '未知';
  const running = active === 'active';
  pill.textContent = 'mihomo: ' + (running ? '运行中' : active);
  pill.className = 'pill ' + (running ? 'ok' : 'bad');
  el('st-ip').textContent = '出口IP: ' + (s.ip || '—');

  // The kill switch pill is shown only while the kill switch is on.
  const ks = s.kill_switch || {};
  const guard = el('st-guard');
  guard.textContent = '断网保护: ' + (ks.paused_until ? '已暂停'
    : ks.gate === 'open' ? '放行' : ks.gate === 'blocked' ? '已断网' : '未知');
  const look = ks.paused_until ? 'warn' : ks.gate === 'open' ? 'ok' : 'bad';
  guard.className = 'pill ' + (ks.enabled ? look : 'hidden');
  guard.title = ks.enabled ? `节点监测: ${ks.watchdog}` + (ks.firewall ? `，防火墙: ${ks.firewall}` : '') : '';

  // Warnings about the host's setup (a DNS service on port 53, another VPN), as the backend sends them.
  const warnings = s.warnings || [];
  const banner = el('warn-banner');
  banner.innerHTML = warnings.map((w) => `<div class="warn-line">${icon('warning')}<span>${esc(w)}</span></div>`)
    .join('');
  banner.classList.toggle('hidden', !warnings.length);
}

let applying = false;

async function applyConfig() {
  if (applying) return;                    // clicks are ignored while an apply runs
  applying = true;
  toast('正在校验并应用…');
  try {
    const r = await api('POST', '/api/apply');
    toast(r.message || (r.ok ? '已应用' : '失败'), r.ok ? 'ok' : 'err');
    if (r.ok) setTimeout(refreshStatus, 1500);
  } finally {
    applying = false;
  }
}

export function init() {
  defineActions({ 'status-refresh': refreshStatus, apply: applyConfig });
}
