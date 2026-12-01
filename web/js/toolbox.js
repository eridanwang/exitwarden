// The tools tab's config diff, rule tester and new controller secret.

import { api } from './api.js';
import { defineActions, el, toast } from './dom.js';
import { esc } from './format.js';
import { icon } from './icons.js';
import { diffLines, ruleSummary, stepLook } from './inspect.js';
import { refreshStatus } from './status.js';

async function showDiff() {
  const r = await api('GET', '/api/config/diff');
  if (!r.ok) {
    if (!r.unauthorized) toast('失败：' + (r.error || '请重试'), 'err');
    return;
  }
  el('diff-notes').textContent = (r.notes || []).join(' ');
  const out = el('diff-out');
  out.classList.remove('hidden');
  if (!r.changed) {
    out.textContent = '没有差异：应用配置将写入与磁盘上相同的配置。';
    return;
  }
  out.innerHTML = diffLines(r.diff)
    .map(([kind, line]) => `<span class="diff-line ${kind}">${esc(line)}</span>`).join('');
}

async function testRule() {
  const value = el('rt-value').value.trim();
  if (!value) {
    toast('请填写域名或 IP', 'err');
    return;
  }
  const port = parseInt(el('rt-port').value, 10) || 443;
  const r = await api('POST', '/api/rule-test', { value, port, udp: el('rt-udp').checked });
  const box = el('rt-out');
  box.classList.remove('hidden');
  if (!r.ok) {
    box.innerHTML = `<div class="err">${esc(r.error || '测试失败')}</div>`;
    return;
  }
  const rows = (r.steps || []).map((step) => {
    const [kind, name, label] = stepLook(step.result);
    return `<div class="st-row ${kind}"><span class="st-dot">${icon(name, label)}</span>`
      + `<span class="st-label rt-line">${esc(step.line)}</span>`
      + `<span class="st-detail muted small">${esc(step.note || '')}</span></div>`;
  }).join('');
  box.innerHTML = `<div class="st-summary">${esc(ruleSummary(r))}</div>` + rows;
}

async function rotateSecret() {
  if (!confirm('更换 mihomo 控制器密钥？\n会生成新密钥并应用配置，mihomo 将重启；面板的登录不受影响。')) return;
  toast('正在更换密钥并应用…');
  const r = await api('POST', '/api/rotate-secret');
  toast(r.message || r.error || (r.ok ? '已更换' : '失败'), r.ok ? 'ok' : 'err');
  if (r.ok) setTimeout(refreshStatus, 1500);
}

export function init() {
  defineActions({ 'config-diff': showDiff, 'rule-test': testRule, 'secret-rotate': rotateSecret });
}
