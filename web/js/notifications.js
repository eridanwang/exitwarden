// The settings tab's notifications: a test message with the values of the form, and the chat field,
// which only Telegram uses. The settings themselves are saved with the other settings.

import { api } from './api.js';
import { defineActions, el, report } from './dom.js';
import { onStateLoaded } from './state.js';

function showChat() {
  el('webhook-chat-row').classList.toggle('hidden', el('set-webhook-format').value !== 'telegram');
}

async function sendTest() {
  const r = await api('POST', '/api/notify/test', {
    settings: {
      webhook_url: el('set-webhook').value.trim(),
      webhook_format: el('set-webhook-format').value,
      webhook_chat_id: el('set-webhook-chat').value.trim(),
    },
  });
  report(r, '测试消息已发送');
}

export function init() {
  onStateLoaded(showChat);
  el('set-webhook-format').addEventListener('change', showChat);
  defineActions({ 'notify-test': sendTest });
}
