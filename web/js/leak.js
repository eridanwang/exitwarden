// The leak block on the tools tab: the leak self-test, pausing and resuming the kill switch, and
// the gate's history.

import { api } from './api.js';
import { defineActions, el, report, toast } from './dom.js';
import { esc } from './format.js';
import { checkRows, exitIpText, historyRows, pauseMinutes, pauseText } from './leakformat.js';
import { refreshStatus } from './status.js';

async function runLeakTest() {
  const box = el('leak-out');
  box.classList.remove('hidden');
  box.innerHTML = '<div class="muted small">正在检查…（比较 TCP 与 UDP 出口需要几秒）</div>';
  const r = await api('POST', '/api/selftest/leak');
  if (!r.ok || !r.result) {
    const why = (r && (r.error || r.message)) || '请重试';
    box.innerHTML = '<div class="err">泄漏自检失败：' + esc(why) + '</div>';
    return;
  }
  box.innerHTML = checkRows(r.result);
  toast(r.result.ok ? '未发现泄漏' : '发现可能的泄漏', r.result.ok ? 'ok' : 'err');
}

async function showHistory() {
  const r = await api('GET', '/api/killswitch/history');
  if (!r.ok) return;
  el('ks-history').innerHTML = historyRows(r.history);
  el('ks-pause-state').textContent = pauseText(r.paused_until);
  el('ks-exit-ip').textContent = exitIpText(r.exit_ip);
}

async function pause() {
  const minutes = pauseMinutes(el('ks-pause-minutes').value);
  if (minutes === null) {
    toast('暂停时长为 1 到 1440 分钟', 'err');
    return;
  }
  const question = `暂停断网保护 ${minutes} 分钟？\n暂停期间闸门放行，mihomo 停止时流量会直接用本机 IP 出网。`;
  if (!confirm(question)) return;
  const r = await api('POST', '/api/killswitch/pause', { minutes });
  if (report(r, `已暂停 ${minutes} 分钟`)) {
    refreshStatus();
    showHistory();
  }
}

async function resume() {
  const r = await api('POST', '/api/killswitch/resume');
  if (report(r, '断网保护已恢复')) {
    refreshStatus();
    showHistory();
  }
}

export function init() {
  defineActions({ 'leak-test': runLeakTest, 'ks-pause': pause, 'ks-resume': resume, 'ks-history': showHistory });
  // The block shows the history as soon as the tools tab is opened.
  document.querySelector('.tab[data-tab="tools"]').addEventListener('click', showHistory);
}
