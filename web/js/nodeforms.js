// The node dialogs: adding nodes from share links, adding a chained exit, editing a node.

import { api } from './api.js';
import { closeDialog, defineActions, el, openDialog, report, toast } from './dom.js';
import { esc } from './format.js';
import { icon } from './icons.js';
import {
  CHAIN_TYPES, TLS_TYPES, TRANSPORTS, UDP_TYPES, chainNode, fieldsFor, nodePatch, transportSupported,
} from './nodefields.js';
import { loadState, state } from './state.js';

/** The button row of a dialog: cancel, then `mainButton` (the markup of the dialog's own action). */
function dialogButtons(mainButton) {
  return `
    <div class="modal-actions">
      <button class="btn" data-action="dialog-close">取消</button>
      ${mainButton}
    </div>`;
}

// ----------------------------------------------------------------- share links: paste, preview, add

function openAddLinks() {
  openDialog(`
    <h3>添加节点</h3>
    <p class="muted small">粘贴一个或多个分享链接（每行一个），或 base64 订阅内容。<br>
      支持 hysteria2 / vless / vmess / trojan / ss / tuic。</p>
    <textarea id="add-text" rows="6"
      placeholder="hysteria2://...&#10;vless://...&#10;vmess://...&#10;trojan://..."></textarea>
    <div class="bar mt-8"><button class="btn" data-action="links-preview">解析预览</button></div>
    <div id="add-preview"></div>
    ${dialogButtons('<button class="btn primary" data-action="links-add">添加</button>')}`);
}

async function previewLinks() {
  const r = await api('POST', '/api/parse', { text: el('add-text').value });
  let html = '';
  for (const n of r.nodes || []) {
    html += `<div class="preview-node">${icon('check')} <b>${esc(n.name)}</b> — ${esc(n.server)}:${esc(n.port)}`
      + `${n.obfs ? ' · 混淆' : ''}${n.skip_cert_verify ? ' · 跳过证书' : ''}</div>`;
  }
  for (const e of r.errors || []) html += `<div class="preview-node preview-error">${esc(e)}</div>`;
  el('add-preview').innerHTML = html || '<p class="muted">无结果</p>';
}

async function addLinks() {
  const r = await api('POST', '/api/nodes', { text: el('add-text').value });
  if (!r.ok) {
    toast('添加失败：' + (r.error || ''), 'err');
    return;
  }
  closeDialog();
  await loadState();
  const unparsed = (r.errors || []).length;
  toast(`已添加 ${(r.added || []).length} 个节点${unparsed ? `（${unparsed} 行无法解析）` : ''}，记得“应用配置”`, 'ok');
}

// ----------------------------------------------------------------- chained exit

// A chained exit is an HTTP or SOCKS5 residential exit that cannot be reached directly from
// mainland China, so it dials through an ordinary node that can (its front node, mihomo's
// dialer-proxy). Only nodes that are not chained themselves are offered, which rules out loops.
function frontOptions(excludeId, selectedId) {
  const fronts = state.nodes.filter((n) => n.id !== excludeId && !n.dialer_proxy && n.server);
  if (!fronts.length) return '<option value="">（请先添加一个国内可达的节点作为前置）</option>';
  return '<option value="">-- 选择前置节点 --</option>' + fronts.map((n) => {
    const label = `${esc(n.name)}（${esc((n.type || '').toUpperCase())}）`;
    return `<option value="${esc(n.id)}"${n.id === selectedId ? ' selected' : ''}>${label}</option>`;
  }).join('');
}

function openAddChain() {
  openDialog(`
    <h3>添加链式代理 <span class="muted small">出口</span></h3>
    <p class="muted small">录入 HTTP/SOCKS5 住宅 IP 代理作为<b>出口</b>。它从国内不能直连，须挂在下面选的「前置代理」（国内可达的节点）后面链式出网，从而用更干净的 IP 上网。<br>
      <b>注意</b>：树莓派这一端的传输层由「前置代理」的协议决定——选 hy2/tuic 走 UDP，选 vless/vmess/trojan 走 TCP。挂链式出口改变不了前置段的协议（UDP 不会被转成 TCP）。</p>
    <div class="grid">
      <label>名称 <input id="ch-name" type="text" placeholder="如 美国家宽"></label>
      <label>类型
        <select id="ch-type"><option value="socks5">SOCKS5</option><option value="http">HTTP</option></select>
      </label>
      <label>服务器 <input id="ch-server" type="text" placeholder="住宅代理地址"></label>
      <label>端口 <input id="ch-port" type="number" placeholder="1080"></label>
      <label>用户名（可空） <input id="ch-user" type="text"></label>
      <label>密码（可空） <input id="ch-pass" type="text"></label>
    </div>
    <label class="row"><input id="ch-tls" type="checkbox"> 启用 TLS（HTTP/HTTPS 代理可选）</label>
    <label class="row"><input id="ch-skip" type="checkbox" checked> 跳过证书校验</label>
    <label>前置代理（必选 · 国内可达的中继节点）
      <select id="ch-front">${frontOptions(null, null)}</select>
    </label>
    ${dialogButtons('<button class="btn primary" data-action="chain-add">添加</button>')}`);
}

async function addChain() {
  const form = {
    type: el('ch-type').value, name: el('ch-name').value, server: el('ch-server').value,
    port: el('ch-port').value, username: el('ch-user').value, password: el('ch-pass').value,
    tls: el('ch-tls').checked, skip: el('ch-skip').checked, front: el('ch-front').value,
  };
  if (!form.front) {
    toast('请选择前置代理节点（链式出口必须挂在它后面）', 'err');
    return;
  }
  if (!form.server.trim()) {
    toast('请填服务器地址', 'err');
    return;
  }
  const r = await api('POST', '/api/nodes', { node: chainNode(form) });
  if (!r.ok) {
    toast('添加失败：' + (r.error || ''), 'err');
    return;
  }
  closeDialog();
  await loadState();
  toast('已添加链式代理，记得“应用配置”', 'ok');
}

// ----------------------------------------------------------------- editing; the fields depend on the protocol

function checkbox(id, checked, label) {
  return `<label class="row"><input id="${id}" type="checkbox"${checked ? ' checked' : ''}> ${label}</label>`;
}

function openEdit(button) {
  const id = button.dataset.id;
  const node = state.nodes.find((n) => n.id === id);
  if (!node) return;
  const type = node.type || 'hysteria2';
  const fields = fieldsFor(type).map(([key, label, inputType]) => {
    const value = esc(node[key] != null ? node[key] : '');
    return `<label>${label}<input data-field="${key}" type="${inputType || 'text'}" value="${value}"></label>`;
  }).join('');
  openDialog(`
    <h3>编辑节点 <span class="muted small">${esc(type.toUpperCase())}</span></h3>
    <div class="grid">${fields}</div>
    ${checkbox('ed-skip', node.skip_cert_verify, '跳过证书校验 (insecure)')}
    ${TLS_TYPES.includes(type) ? checkbox('ed-tls', node.tls, '启用 TLS') : ''}
    ${UDP_TYPES.includes(type) ? checkbox('ed-udp', node.udp !== false, '启用 UDP 中继（关掉则该节点只转 TCP；全局“强制 TCP”会覆盖此项）') : ''}
    ${type === 'hysteria2' ? checkbox('ed-fopen', node.fast_open, 'fast-open') : ''}
    ${CHAIN_TYPES.includes(type) ? `<label>前置代理（必选 · 国内可达的中继节点）
      <select id="ed-front">${frontOptions(id, node.dialer_proxy)}</select></label>` : ''}
    ${dialogButtons(`<button class="btn primary" data-action="node-save" data-id="${esc(id)}">保存</button>`)}`);
}

async function saveEdit(button) {
  const inputs = [...el('modal-card').querySelectorAll('input[data-field]')];
  const network = inputs.find((input) => input.dataset.field === 'network');
  const node = state.nodes.find((n) => n.id === button.dataset.id) || {};
  if (network && !transportSupported(node.type, network.value)) {
    toast('传输只支持 ' + (TRANSPORTS[node.type] || ['tcp']).join('/'), 'err');
    return;
  }
  const patch = nodePatch(inputs.map((input) => [input.dataset.field, input.value]));
  patch.skip_cert_verify = el('ed-skip').checked;
  if (el('ed-tls')) patch.tls = el('ed-tls').checked;
  if (el('ed-udp')) patch.udp = el('ed-udp').checked;
  if (el('ed-fopen')) patch.fast_open = el('ed-fopen').checked;
  const front = el('ed-front');
  if (front) {
    if (!front.value) {
      toast('链式出口必须选择前置代理', 'err');
      return;
    }
    patch.dialer_proxy = front.value;
  }
  const r = await api('PUT', '/api/nodes/' + button.dataset.id, patch);
  closeDialog();
  await loadState();
  report(r, '已保存，记得“应用配置”');
}

export function init() {
  defineActions({
    'links-open': openAddLinks,
    'links-preview': previewLinks,
    'links-add': addLinks,
    'chain-open': openAddChain,
    'chain-add': addChain,
    'node-edit': openEdit,
    'node-save': saveEdit,
  });
}
