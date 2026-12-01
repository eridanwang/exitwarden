// The settings tab: mihomo's settings. Access to the panel itself is in panelaccess.js.

import { api } from './api.js';
import { defineActions, el, report } from './dom.js';
import { SETTING_FIELDS, formToSettings, settingsToForm } from './settingfields.js';
import { loadState, onStateLoaded, state } from './state.js';

/** The checkboxes of a field of the kind checks. */
function boxes(id) {
  return [...el(id).querySelectorAll('input[type="checkbox"]')];
}

function render() {
  const settings = state.settings || {};
  const form = settingsToForm(settings);
  for (const [id, , kind] of SETTING_FIELDS) {
    if (kind === 'bool') el(id).checked = form[id];
    else if (kind === 'checks') for (const box of boxes(id)) box.checked = form[id].includes(box.value);
    else el(id).value = form[id];
  }
  el('gw-ip').textContent = location.hostname || '树莓派IP';
  el('gw-port').textContent = settings.mixed_port || 7890;
}

async function save() {
  const form = {};
  for (const [id, , kind] of SETTING_FIELDS) {
    if (kind === 'bool') form[id] = el(id).checked;
    else if (kind === 'checks') form[id] = boxes(id).filter((box) => box.checked).map((box) => box.value);
    else form[id] = el(id).value;
  }
  const r = await api('PUT', '/api/settings', { settings: formToSettings(form) });
  if (report(r, '设置已保存，记得“应用配置”')) await loadState();
}

export function init() {
  onStateLoaded(render);
  defineActions({ 'settings-save': save });
}
