// Subscriptions, on the nodes tab: the list with the traffic and expiry that each provider reports,
// adding, updating and deleting them, and the interval of the automatic update.

import { api } from './api.js';
import { defineActions, el, report, toast } from './dom.js';
import { esc } from './format.js';
import { loadState, onStateLoaded, state } from './state.js';
import { expired, usageText } from './subinfo.js';

/** The line of a subscription card with its traffic and expiry, when the provider reports them. */
function usageLine(sub) {
  const text = usageText(sub.usage);
  if (!text) return '';
  return `<div class="small sub-usage ${expired(sub.usage) ? 'sub-error' : 'muted'}">${esc(text)}</div>`;
}

function render() {
  const subs = state.subscriptions || [];
  el('sub-list').innerHTML = subs.length ? subs.map((s) => `
    <div class="node">
      <div class="info"><div class="name">${esc(s.name)}</div>
        <div class="addr">${esc(s.url)}</div>
        <div class="muted small">节点 ${Number(s.count) || 0} · 更新于 ${esc(s.updated || '从未')}</div>
        ${usageLine(s)}
        ${s.last_error ? `<div class="small sub-error">上次失败：${esc(s.last_error)}</div>` : ''}</div>
      <button class="btn small" data-action="sub-update" data-id="${esc(s.id)}">更新</button>
      <button class="btn small danger" data-action="sub-delete" data-id="${esc(s.id)}">删除</button>
    </div>`).join('') : '<p class="muted small">暂无订阅。粘贴订阅链接，会定时自动更新节点。</p>';
  el('sub-interval').value = state.sub_interval_hours || 12;
}

async function addSub() {
  const url = el('sub-url').value.trim();
  if (!url) {
    toast('请填订阅链接', 'err');
    return;
  }
  toast('正在拉取订阅…');
  const r = await api('POST', '/api/subs', { url, name: el('sub-name').value.trim() || '订阅' });
  // /api/subs answers ok also when fetching or parsing failed; the node count tells success.
  if (r.ok && r.count) {
    el('sub-url').value = '';
    el('sub-name').value = '';
    await loadState();
    toast(`订阅已添加，${r.count} 个节点已生效`, 'ok');
  } else if (r.ok) {
    await loadState();
    toast('订阅已添加，但未解析到节点：' + ((r.errors || []).slice(0, 2).join('；') || '请检查链接或格式'), 'err');
  } else {
    toast('添加失败：' + (r.error || ''), 'err');
  }
}

// /api/subs/update answers ok also when a subscription failed, so success is reported only when
// the answer counts updated nodes.
function reportUpdate(r, prefix) {
  if (r.ok && r.count) toast(`${prefix} ${r.count} 个节点并生效`, 'ok');
  else if (r.ok) toast('未更新到新节点，请检查订阅链接是否可访问', 'err');
  else toast('更新失败：' + (r.error || ''), 'err');
}

async function updateSub(button) {
  toast('更新中…');
  const r = await api('POST', '/api/subs/update', { id: button.dataset.id });
  await loadState();
  reportUpdate(r, '已更新');
}

async function updateAllSubs() {
  if (!(state.subscriptions || []).length) {
    toast('没有订阅', 'err');
    return;
  }
  toast('更新中…');
  const r = await api('POST', '/api/subs/update', { id: 'all' });
  await loadState();
  reportUpdate(r, '已更新共');
}

async function deleteSub(button) {
  const id = button.dataset.id;
  const sub = (state.subscriptions || []).find((s) => s.id === id);
  if (!confirm(`删除订阅「${sub ? sub.name : id}」及其节点？`)) return;
  const r = await api('DELETE', '/api/subs/' + id);
  await loadState();
  report(r, '已删除，记得“应用配置”');
}

async function saveInterval() {
  const hours = parseInt(el('sub-interval').value, 10) || 12;
  const r = await api('PUT', '/api/settings', { settings: {}, sub_interval_hours: hours });
  report(r, '已保存，自动更新间隔已生效');
}

export function init() {
  onStateLoaded(render);
  defineActions({
    'sub-add': addSub,
    'sub-update': updateSub,
    'sub-update-all': updateAllSubs,
    'sub-delete': deleteSub,
    'sub-interval-save': saveInterval,
  });
}
