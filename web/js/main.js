// Entry point of the panel: starts the views, shows the login or the panel, and switches tabs.
// index.html loads this module and nothing else.

import { api, endSession, hasSession, logIn, loginRequired, onUnauthorized } from './api.js';
import { defineActions, el, listenForActions } from './dom.js';
import * as leak from './leak.js';
import * as nodeForms from './nodeforms.js';
import * as nodes from './nodes.js';
import * as notifications from './notifications.js';
import * as panelAccess from './panelaccess.js';
import * as rules from './rules.js';
import * as settings from './settings.js';
import { loadState } from './state.js';
import * as status from './status.js';
import * as subs from './subs.js';
import * as toolbox from './toolbox.js';
import * as tools from './tools.js';
import * as traffic from './traffic.js';

function showLogin() {
  traffic.stop();
  el('login').classList.remove('hidden');
  el('app').classList.add('hidden');
}

function showApp() {
  el('login').classList.add('hidden');
  el('app').classList.remove('hidden');
}

async function logInWithForm(event) {
  event.preventDefault();
  const answer = await logIn(el('login-pw').value);
  if (!answer.ok) {
    el('login-err').textContent = answer.error || '密码错误';
    return;
  }
  el('login-pw').value = '';
  el('login-err').textContent = '';
  await loadState();
  showApp();
  status.refreshStatus();
}

async function logOut() {
  await api('POST', '/api/logout');
  endSession();
  showLogin();
}

function switchTab(name) {
  // Leaving the routing tab with unsaved edits asks first; the edits stay in the page, unsaved.
  const leavingRules = !el('tab-rules').classList.contains('hidden') && name !== 'rules';
  if (leavingRules && rules.hasUnsavedChanges()
      && !confirm('路由有未保存的修改，切走后仍会保留但不会生效。继续切换？')) return;
  for (const tab of document.querySelectorAll('.tab')) tab.classList.toggle('active', tab.dataset.tab === name);
  for (const pane of document.querySelectorAll('.tab-pane')) pane.classList.toggle('hidden', pane.id !== 'tab-' + name);
  if (name === 'traffic') traffic.start();     // the traffic figures are polled on their tab only
  else traffic.stop();
}

async function boot() {
  if (await loginRequired() && !hasSession()) {
    showLogin();
    return;
  }
  if (await loadState()) {
    showApp();
    status.refreshStatus();
  }
}

onUnauthorized(showLogin);
listenForActions();
for (const view of [status, subs, nodes, nodeForms, rules, traffic, settings, notifications, panelAccess, tools,
  toolbox, leak]) view.init();
defineActions({ logout: logOut });
el('login').querySelector('form').addEventListener('submit', logInWithForm);
document.querySelector('.tabs').addEventListener('click', (event) => {
  const tab = event.target.closest('[data-tab]');
  if (tab) switchTab(tab.dataset.tab);
});
boot();
