// The tools tab: the config preview, exported links, exitwarden's log, mihomo's service, the
// self-test, default settings, backup and restore, and uninstalling.

import { api } from './api.js';
import { defineActions, el, report, toast } from './dom.js';
import { esc } from './format.js';
import { icon } from './icons.js';
import { refreshStatus } from './status.js';
import { loadState } from './state.js';
import { stop as stopTraffic } from './traffic.js';

function showOutput(text) {
  const box = el('tools-out');
  box.classList.remove('hidden');
  box.textContent = text;
}

async function showConfig() {
  const r = await api('GET', '/api/config');
  showOutput(r.config || r.error || '');
}

async function exportLinks() {
  const r = await api('GET', '/api/export');
  showOutput((r.links || []).join('\n') || '（无节点）');
}

// exitwarden's own log, for tracing errors; the traffic tab shows mihomo's journal.
async function showLog() {
  const r = await api('GET', '/api/syslogs?n=300');
  showOutput((r.logs || []).join('') || r.error || '（无日志）');
}

const VERBS = { restart: '重启', stop: '停止', start: '启动' };

async function controlService(button) {
  const op = button.dataset.op;
  const verb = VERBS[op] || op;
  if (op !== 'restart' && !confirm(`确定${verb} mihomo 服务？`)) return;
  const r = await api('POST', '/api/service', { action: op });
  if (report(r, `已${verb} mihomo`)) setTimeout(refreshStatus, 1200);
}

const CHECK_ICONS = {
  ok: ['check', '通过'], warn: ['alert', '警告'], fail: ['cross', '失败'], skip: ['dash', '跳过'],
};

async function runSelfTest() {
  const box = el('selftest-out');
  box.classList.remove('hidden');
  box.innerHTML = '<div class="muted small">正在自检…（探测出口 IP 可能需要几秒）</div>';
  const r = await api('POST', '/api/selftest', { probe_ip: true });
  if (!r.ok || !r.result) {
    box.innerHTML = '<div class="err">自检失败：' + esc((r && (r.error || r.message)) || '请重试') + '</div>';
    return;
  }
  const result = r.result;
  const summary = result.summary || {};
  const rows = (result.checks || []).map((c) => {
    const [name, label] = CHECK_ICONS[c.status] || ['alert', c.status];
    return `<div class="st-row ${esc(c.status)}"><span class="st-dot">${icon(name, label)}</span>`
      + `<span class="st-label">${esc(c.label)}</span>`
      + `<span class="st-detail muted small">${esc(c.detail || '')}</span></div>`;
  }).join('');
  const count = (key) => Number(summary[key]) || 0;
  const counts = `通过 ${count('ok')} · 警告 ${count('warn')} · 失败 ${count('fail')} · 跳过 ${count('skip')}`;
  box.innerHTML = `<div class="st-summary">${counts}</div>` + rows;
  toast(result.ok ? '自检通过' : '自检发现问题', result.ok ? 'ok' : 'err');
}

async function restoreDefaults() {
  if (!confirm('把“设置”恢复为出厂默认？\n会重置设置页各项与分流预设、兜底策略；不影响节点、订阅、路由规则与面板密码。\n恢复后需点“应用配置”才生效。')) return;
  const r = await api('POST', '/api/restore-defaults');
  if (report(r, r.message || '已恢复默认设置')) await loadState();
}

// Backup and restore of the whole state. The backup holds node credentials in plain text.
async function downloadBackup() {
  const r = await api('GET', '/api/backup');
  if (!r.ok || !r.state) {
    if (!r.unauthorized) toast('失败：' + (r.error || '请重试'), 'err');
    return;
  }
  // The file holds the state object itself, which "从文件恢复" and `exitwarden restore` read.
  const blob = new Blob([JSON.stringify(r.state, null, 2)], { type: 'application/json' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = 'exitwarden-backup.json';
  link.click();
  URL.revokeObjectURL(link.href);
  toast('已下载备份', 'ok');
}

async function restoreFromFile(event) {
  const input = event.target;
  const file = input.files[0];
  if (!file) return;
  if (!confirm('确认用该备份覆盖当前状态？')) {
    input.value = '';
    return;
  }
  let backup;
  try {
    backup = JSON.parse(await file.text());
  } catch (e) {
    toast('备份文件不是合法 JSON', 'err');
    input.value = '';
    return;
  }
  const r = await api('POST', '/api/restore', { state: backup });
  if (report(r, '已恢复，记得“应用配置”')) await loadState();
  input.value = '';
}

async function uninstall() {
  const purge = el('uninstall-purge').checked;
  const question = purge
    ? '【高危】将卸载 exitwarden，并删除全部状态（节点 / 订阅 / 设置，不可恢复），以及 exitwarden 安装的 mihomo 二进制和配置。\n\n确定继续？'
    : '将卸载 exitwarden（停止并移除 mihomo 与面板服务），保留 /etc/exitwarden 状态以便重装。\n\n确定继续？';
  if (!confirm(question)) return;
  if (purge && !confirm('再次确认：purge 会彻底删除所有节点 / 订阅 / 设置，且无法恢复。仍要继续？')) return;
  const r = await api('POST', '/api/uninstall', { confirm: true, purge });
  if (!r.ok) {
    toast('失败：' + (r.error || r.message || '请重试'), 'err');
    return;
  }
  stopTraffic();
  // Uninstalling stops the panel's service, so the page loses its backend: a closing notice takes
  // the panel's place instead of one failed request after another.
  el('app').innerHTML = `<div class="farewell muted">
    <h2>exitwarden 正在卸载</h2><p>卸载已在后台独立进程执行，本面板随即下线。</p>
    <p>${purge ? '已选择 <b>purge</b>：二进制、配置与全部状态将一并删除。' : '已保留 <code>/etc/exitwarden</code> 状态，可重装恢复。'}</p>
    <p class="small">如需确认结果，可在树莓派上运行 <code>systemctl status mihomo exitwarden-web</code>。</p></div>`;
}

export function init() {
  el('restore-file').addEventListener('change', restoreFromFile);
  defineActions({
    'config-show': showConfig,
    'links-export': exportLinks,
    'log-show': showLog,
    service: controlService,
    selftest: runSelfTest,
    'defaults-restore': restoreDefaults,
    'backup-download': downloadBackup,
    uninstall,
  });
}
