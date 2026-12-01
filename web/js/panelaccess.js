// The settings tab's panel access: the panel's port, address and password, HTTPS with the
// fingerprint of its certificate, and ending every session.

import { api } from './api.js';
import { defineActions, el, report } from './dom.js';
import { accessUpdate, panelAddress } from './settingfields.js';
import { loadState, onStateLoaded, state } from './state.js';

function render() {
  const webui = state.webui || {};
  el('web-port').value = webui.port || 8088;
  el('web-bind').value = webui.bind || '0.0.0.0';
  el('web-pw').value = '';
  // Unticked on every render, so that a tick left in place cannot remove the password by mistake.
  el('web-pw-clear').checked = false;
  el('web-https').checked = Boolean(webui.https);
  el('web-pw-hint').textContent = webui.has_password ? '当前已设密码' : '当前未设密码（仅本机可访问）';
  el('web-fingerprint').textContent = webui.fingerprint || '';
  el('web-cert').classList.toggle('hidden', !(webui.https && webui.fingerprint));
}

/**
 * The panel answers at its new address once it has switched HTTPS, and no longer at this page's,
 * so the page says where to go instead of loading the state again.
 */
function showMoved(answer, port) {
  const address = panelAddress(answer.https, location.hostname, port);
  el('web-moved-text').textContent = answer.https
    ? `面板已改用 HTTPS，证书 SHA-256 指纹为 ${answer.fingerprint}。请打开新地址，并核对浏览器显示的指纹与此一致：`
    : '面板已改回 HTTP。请打开新地址：';
  el('web-moved-link').href = address;
  el('web-moved-link').textContent = address;
  el('web-moved').classList.remove('hidden');
}

async function save() {
  const https = el('web-https').checked;
  const switching = https !== Boolean((state.webui || {}).https);
  if (switching && https && !confirm('改用 HTTPS？\n面板将使用自签名证书，浏览器会提示证书不受信任；请核对证书指纹后再继续访问。')) return;
  if (switching && !https && !confirm('改回 HTTP？之后密码与数据将以明文在局域网中传输。')) return;
  const body = accessUpdate({
    port: el('web-port').value, bind: el('web-bind').value,
    password: el('web-pw').value, clear: el('web-pw-clear').checked, https,
  });
  const r = await api('PUT', '/api/webui', body);
  if (!report(r, r.restart ? '面板设置已保存，面板正在重启监听' : '面板设置已保存（端口/地址改动需重启面板服务）')) return;
  el('web-pw').value = '';
  el('web-pw-clear').checked = false;
  if (r.restart) {
    state.webui = { ...(state.webui || {}), https: r.https, fingerprint: r.fingerprint };
    showMoved(r, body.port);
  } else {
    await loadState();
  }
}

async function endSessions() {
  if (!confirm('结束所有已登录的会话（包括当前会话）？之后需要重新登录。')) return;
  const r = await api('POST', '/api/sessions/end');
  // With the sessions gone, loading the state is answered 401, which shows the login.
  if (report(r, '已结束所有会话，请重新登录')) await loadState();
}

export function init() {
  onStateLoaded(render);
  defineActions({ 'access-save': save, 'sessions-end': endSessions });
}
