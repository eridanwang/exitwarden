// The node list, on the nodes tab: choosing the exit (a node, or AUTO), the order of the nodes
// (buttons and drag and drop), the local edits of a subscription's node, deleting a node, and
// latency tests.

import { api } from './api.js';
import { defineActions, el, report, toast } from './dom.js';
import { delayClass, delayText, esc } from './format.js';
import { icon } from './icons.js';
import { loadState, onStateLoaded, state } from './state.js';
import { editedFields } from './subinfo.js';

/** Whether the user has edited fields of this subscription's node, which a refresh keeps. */
function hasLocalEdits(node) {
  return Boolean(node.local_edits && Object.keys(node.local_edits).length);
}

let delays = {};                 // node id -> latency from the last test

function tagsOf(node) {
  const tags = [(node.type || 'hysteria2').toUpperCase()];
  if (node.dialer_proxy) {
    const front = state.nodes.find((n) => n.id === node.dialer_proxy);
    tags.push('链式→' + (front ? front.name : '前置缺失'));
  }
  if (node.network && node.network !== 'tcp') tags.push(node.network);
  if (node.reality_pbk) tags.push('reality');
  if (node.sub) {
    const sub = (state.subscriptions || []).find((s) => s.id === node.sub);
    tags.push('订阅:' + (sub ? sub.name : node.sub));
  }
  if (hasLocalEdits(node)) tags.push('本地修改');
  if (node.obfs) tags.push('混淆:' + node.obfs);
  if (node.ports) tags.push('端口跳跃:' + node.ports);
  if (node.skip_cert_verify) tags.push('跳过证书校验');
  return tags;
}

function rowHtml(node) {
  const active = !state.auto_select && node.id === state.active;
  const id = esc(node.id);
  const ms = delays[node.id];
  return `<div class="node${active ? ' active' : ''}" draggable="true" data-id="${id}">
      <button class="dot" title="设为当前出口" aria-label="设为当前出口" aria-pressed="${active}"
        data-action="node-select" data-id="${id}"></button>
      <div class="info">
        <div class="name">${esc(node.name)}</div>
        <div class="addr">${esc(node.server)}:${esc(node.port)}</div>
        <div class="tags">${tagsOf(node).map((t) => `<span class="tag">${esc(t)}</span>`).join('')}</div>
      </div>
      <div class="delay ${delayClass(ms)}">${delayText(ms)}</div>
      <button class="btn small" title="上移" aria-label="上移" data-action="node-move" data-id="${id}"
        data-step="-1">${icon('arrow-up')}</button>
      <button class="btn small" title="下移" aria-label="下移" data-action="node-move" data-id="${id}"
        data-step="1">${icon('arrow-down')}</button>
      ${hasLocalEdits(node) ? `<button class="btn small" title="撤销本地修改，恢复为订阅中的值"
        data-action="node-revert" data-id="${id}">撤销修改</button>` : ''}
      <button class="btn small" data-action="node-edit" data-id="${id}">编辑</button>
      <button class="btn small danger" data-action="node-delete" data-id="${id}">删除</button>
    </div>`;
}

function render() {
  const nodes = state.nodes;
  el('node-count').textContent = `（${nodes.length}）`;
  const list = el('node-list');
  if (!nodes.length) {
    list.innerHTML = '<p class="muted">还没有节点，点击右上角“添加节点”，把 hy2 链接粘贴进去即可。</p>';
    return;
  }
  // AUTO is the url-test group of the rendered config, which exists once there are two nodes.
  const auto = nodes.length > 1 ? `<div class="node${state.auto_select ? ' active' : ''}">
      <button class="dot" title="自动选用最快的节点" aria-label="自动选用最快的节点"
        aria-pressed="${Boolean(state.auto_select)}" data-action="node-select" data-id="AUTO"></button>
      <div class="info"><div class="name">自动选择（AUTO）</div>
        <div class="addr">定时测速选出最快的节点；有其它节点变得更快时会自动切换。</div></div>
    </div>` : '';
  list.innerHTML = auto + nodes.map(rowHtml).join('');
}

async function selectNode(button) {
  const id = button.dataset.id;
  const r = await api('POST', '/api/active', { id });
  if (!r.ok) {
    toast('切换失败：' + (r.error || ''), 'err');
    return;
  }
  if (id === 'AUTO') {
    state.auto_select = true;
  } else {
    state.active = id;
    state.auto_select = false;
  }
  render();
  toast(r.live ? '已切换当前节点（已生效）' : '已选为当前节点，点“应用配置并重启”后生效', 'ok');
}

/** Shows the nodes in the order of `ids` at once, then saves that order. */
async function saveOrder(ids) {
  state.nodes.sort((a, b) => ids.indexOf(a.id) - ids.indexOf(b.id));
  render();
  const r = await api('POST', '/api/nodes/order', { order: ids });
  if (!r.ok) {
    toast('排序保存失败', 'err');
    await loadState();                     // shows the saved order again
  }
}

/** Moves the node `id` to the place of the node `target`; the nodes in between shift by one. */
function moveTo(id, target) {
  const ids = state.nodes.map((n) => n.id);
  const from = ids.indexOf(id);
  const to = ids.indexOf(target);
  if (from < 0 || to < 0 || from === to) return;
  ids.splice(to, 0, ids.splice(from, 1)[0]);
  saveOrder(ids);
}

// The up and down buttons, which unlike drag and drop also work on a touch screen.
function moveByStep(button) {
  const ids = state.nodes.map((n) => n.id);
  const target = ids[ids.indexOf(button.dataset.id) + Number(button.dataset.step)];
  if (target !== undefined) moveTo(button.dataset.id, target);
}

// Drag and drop, with listeners on the list, so that they outlast every render of its rows.
let dragged = null;              // id of the node being dragged

function rowAt(event) {
  const target = event.target instanceof Element ? event.target : event.target.parentElement;
  return target && target.closest('.node[data-id]');
}

function listenForDrags(list) {
  list.addEventListener('dragstart', (event) => {
    const row = rowAt(event);
    if (!row) return;
    dragged = row.dataset.id;
    event.dataTransfer.effectAllowed = 'move';
    event.dataTransfer.setData('text/plain', dragged);   // some browsers start a drag only with data
  });
  list.addEventListener('dragover', (event) => {
    if (dragged && rowAt(event)) event.preventDefault();
  });
  list.addEventListener('drop', (event) => {
    const row = rowAt(event);
    if (!dragged || !row) return;
    event.preventDefault();
    const id = dragged;
    dragged = null;
    moveTo(id, row.dataset.id);
  });
  list.addEventListener('dragend', () => {
    dragged = null;
  });
}

async function deleteNode(button) {
  const id = button.dataset.id;
  const node = state.nodes.find((n) => n.id === id);
  // A chained exit whose front node (dialer_proxy) is deleted is left out of the config, so the
  // confirmation names those exits.
  const chained = state.nodes.filter((n) => n.dialer_proxy === id);
  let question = `删除节点「${node ? node.name : id}」？`;
  if (chained.length) {
    question += '\n\n注意：它是以下链式出口的前置代理，删除后这些出口将不再生效（节点仍保留在列表，需改选其它前置）：\n'
      + chained.map((n) => '· ' + n.name).join('\n');
  }
  if (!confirm(question)) return;
  const r = await api('DELETE', '/api/nodes/' + id);
  await loadState();
  report(r, '已删除，记得“应用配置”');
}

// A refresh of the subscription keeps the fields the user edited; dropping the edits gives the
// node the subscription's values again.
async function revertNode(button) {
  const id = button.dataset.id;
  const node = state.nodes.find((n) => n.id === id);
  const fields = node ? editedFields(node).join('、') : '';
  if (!confirm(`撤销节点「${node ? node.name : id}」的本地修改（${fields}），恢复为订阅中的值？`)) return;
  const r = await api('POST', '/api/nodes/revert/' + id);
  await loadState();
  report(r, '已恢复为订阅中的值，记得“应用配置”');
}

async function testDelays() {
  toast('测速中…');
  const r = await api('GET', '/api/delays');
  if (r.ok) {
    delays = r.delays || {};
    render();
    toast('测速完成', 'ok');
  } else {
    toast('测速需要 mihomo 正在运行', 'err');
  }
}

export function init() {
  onStateLoaded(render);
  listenForDrags(el('node-list'));
  defineActions({
    'node-select': selectNode,
    'node-move': moveByStep,
    'node-delete': deleteNode,
    'node-revert': revertNode,
    'nodes-test': testDelays,
  });
}
