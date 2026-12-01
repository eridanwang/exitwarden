// The settings tab: mihomo's settings, and access to the panel itself (port, address, password).

import { api } from './api.js';
import { defineActions, el, report } from './dom.js';
import { SETTING_FIELDS, accessUpdate, formToSettings, settingsToForm } from './settingfields.js';
import { loadState, onStateLoaded, state } from './state.js';

function render() {
  const settings = state.settings || {};
  const form = settingsToForm(settings);
  for (const [id, , kind] of SETTING_FIELDS) {
    if (kind === 'bool') el(id).checked = form[id];
    else el(id).value = form[id];
  }
  el('gw-ip').textContent = location.hostname || '树莓派IP';
  el('gw-port').textContent = settings.mixed_port || 7890;

  const webui = state.webui || {};
  el('web-port').value = webui.port || 8088;
  el('web-bind').value = webui.bind || '0.0.0.0';
  el('web-pw').value = '';
  // Unticked on every render, so that a tick left in place cannot remove the password by mistake.
  el('web-pw-clear').checked = false;
  el('web-pw-hint').textContent = webui.has_password ? '当前已设密码' : '当前未设密码（仅本机可访问）';
}

async function save() {
  const form = {};
  for (const [id, , kind] of SETTING_FIELDS) form[id] = kind === 'bool' ? el(id).checked : el(id).value;
  const r = await api('PUT', '/api/settings', { settings: formToSettings(form) });
  if (report(r, '设置已保存，记得“应用配置”')) await loadState();
}

async function saveAccess() {
  const body = accessUpdate({
    port: el('web-port').value, bind: el('web-bind').value,
    password: el('web-pw').value, clear: el('web-pw-clear').checked,
  });
  const r = await api('PUT', '/api/webui', body);
  if (report(r, '面板设置已保存（端口/地址改动需重启面板服务）')) {
    el('web-pw').value = '';
    el('web-pw-clear').checked = false;
    await loadState();
  }
}

export function init() {
  onStateLoaded(render);
  defineActions({ 'settings-save': save, 'access-save': saveAccess });
}
