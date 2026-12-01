// The routing tab: the rule rows with a live preview of the line each one generates, the presets
// and the fallback policy. Edits stay in the page until they are saved, also when the state is
// loaded again in the meantime.

import { api } from './api.js';
import { RULE_TYPES, previewRule, strip } from './classify.js';
import { defineActions, el, toast } from './dom.js';
import { esc } from './format.js';
import { icon } from './icons.js';
import { presetLabel } from './presets.js';
import { onStateLoaded, state } from './state.js';

let dirty = false;               // edits that are not saved yet
let rules = [];                  // the rows as edited
let presets = [];                // keys of the ticked presets
let finalPolicy = 'PROXY';

/** Whether the routing tab has edits that are not saved. */
export function hasUnsavedChanges() {
  return dirty;
}

function nodeOptions(selectedId) {
  if (!state.nodes.length) return '<option value="">（请先添加节点）</option>';
  return '<option value="">— 选择节点 —</option>' + state.nodes.map((n) => {
    const label = `${n.name || n.id} (${(n.type || 'hy2').toUpperCase()}${n.dialer_proxy ? ' · 链式' : ''})`;
    return `<option value="${esc(n.id)}"${n.id === selectedId ? ' selected' : ''}>${esc(label)}</option>`;
  }).join('');
}

function option(value, label, selected) {
  return `<option value="${value}"${selected ? ' selected' : ''}>${label}</option>`;
}

function rowHtml(rule, i) {
  const policy = String(rule.policy || 'PROXY').toUpperCase();
  const types = RULE_TYPES.map(([value, label]) => option(value, label, rule.type === value)).join('');
  const nodeChoice = policy === 'NODE'
    ? `<select data-key="node" title="该域名走此节点（链式节点会自动经前置出网）">${nodeOptions(rule.node)}</select>`
    : '';
  return `<div class="rule-row" data-i="${i}">
    <input data-key="value" value="${esc(rule.value)}" placeholder="*.cn / github.com / 1.2.3.0/24">
    <select data-key="type">${types}</select>
    <select data-key="policy">
      ${option('PROXY', '代理', policy === 'PROXY')}
      ${option('DIRECT', '直连', policy === 'DIRECT')}
      ${option('REJECT', '拦截', policy === 'REJECT')}
      ${option('NODE', '指定节点', policy === 'NODE')}
    </select>
    ${nodeChoice}
    <span class="gen">${esc(previewRule(rule, state.nodes))}</span>
    <button class="btn small danger" title="删除规则" aria-label="删除规则" data-action="rule-delete"
      data-i="${i}">${icon('cross')}</button>
  </div>`;
}

function render() {
  el('rule-list').innerHTML = rules.map(rowHtml).join('');
  el('final-policy').value = finalPolicy;
  const ticked = new Set(presets);
  el('preset-list').innerHTML = (state.preset_catalog || []).map((preset) => {
    const label = presetLabel(preset);
    return `<label class="row" title="${esc(label.desc)}"><input type="checkbox" value="${esc(preset.key)}"`
      + `${ticked.has(preset.key) ? ' checked' : ''}> ${esc(label.name)}</label>`;
  }).join('');
}

function fromState(loaded) {
  if (!dirty) {
    const settings = loaded.settings || {};
    rules = (loaded.rules || []).map((rule) => ({ ...rule }));
    presets = [...(settings.presets || [])];
    finalPolicy = settings.final || 'PROXY';
  }
  render();
}

function edit(field) {
  const i = Number(field.closest('.rule-row').dataset.i);
  const rule = rules[i];
  const key = field.dataset.key;
  rule[key] = field.value;
  dirty = true;
  if (key === 'policy') {
    // A node target belongs to policy NODE only. Switching to or from it adds or removes the node
    // select, so the rows are rendered again; no text input has the focus during a select change.
    if (field.value !== 'NODE') delete rule.node;
    else if (!rule.node) rule.node = '';
    render();
    return;
  }
  // Only this row's preview changes, so the text input keeps the focus.
  field.closest('.rule-row').querySelector('.gen').textContent = previewRule(rule, state.nodes);
}

function addRule() {
  rules.push({ value: '', type: 'auto', policy: 'PROXY' });
  dirty = true;
  render();
}

function deleteRule(button) {
  rules.splice(Number(button.dataset.i), 1);
  dirty = true;
  render();
}

async function save() {
  const saved = rules.filter((rule) => strip(rule.value)).map((rule) => {
    const out = { value: rule.value, type: rule.type || 'auto', policy: rule.policy || 'PROXY' };
    // The node is sent only for policy NODE with a node chosen; the server goes by the node when a
    // rule has one, and by the policy otherwise.
    if (String(rule.policy || '').toUpperCase() === 'NODE' && rule.node) out.node = rule.node;
    return out;
  });
  const r1 = await api('PUT', '/api/rules', { rules: saved });
  const r2 = await api('PUT', '/api/settings', { settings: { final: finalPolicy, presets: [...presets] } });
  if (r1.ok && r2.ok) {
    dirty = false;
    toast('路由已保存，记得“应用配置”', 'ok');
  } else {
    toast('保存失败：' + (r1.error || r2.error || ''), 'err');
  }
}

export function init() {
  onStateLoaded(fromState);
  const list = el('rule-list');
  list.addEventListener('input', (event) => {
    if (event.target.matches('input[data-key]')) edit(event.target);
  });
  list.addEventListener('change', (event) => {
    if (event.target.matches('select[data-key]')) edit(event.target);
  });
  el('preset-list').addEventListener('change', () => {
    presets = [...el('preset-list').querySelectorAll('input:checked')].map((box) => box.value);
    dirty = true;
  });
  el('final-policy').addEventListener('change', (event) => {
    finalPolicy = event.target.value;
    dirty = true;
  });
  defineActions({ 'rule-add': addRule, 'rule-delete': deleteRule, 'rules-save': save });
  // Leaving the page with unsaved routing edits asks first.
  window.addEventListener('beforeunload', (event) => {
    if (dirty) {
      event.preventDefault();
      event.returnValue = '';
    }
  });
}
