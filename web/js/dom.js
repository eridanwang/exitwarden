// Small DOM helpers shared by the views: element lookup, the toast, the dialog, and the click
// actions that elements name with data-action.

export function el(id) {
  return document.getElementById(id);
}

let toastTimer = null;

/** Shows `message` at the bottom of the page for a few seconds; `kind` is 'ok', 'err' or none. */
export function toast(message, kind) {
  const box = el('toast');
  box.textContent = message;
  box.className = 'toast ' + (kind || '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => box.classList.add('hidden'), 2800);
}

/** Reports the answer to a write: `okMessage` on success, the server's error otherwise. */
export function report(answer, okMessage) {
  const ok = Boolean(answer && answer.ok);
  toast(ok ? okMessage : '失败：' + ((answer && (answer.error || answer.message)) || '请重试'), ok ? 'ok' : 'err');
  return ok;
}

/** Opens the dialog with `html` as its content. */
export function openDialog(html) {
  el('modal-card').innerHTML = html;
  el('modal').classList.remove('hidden');
}

export function closeDialog() {
  el('modal').classList.add('hidden');
}

const actions = new Map([['dialog-close', closeDialog]]);

/**
 * Registers click handlers by action name. A click on an element with data-action="NAME", or on
 * anything inside it, calls handlers[NAME](element, event); the element's other data-* attributes
 * carry the arguments.
 */
export function defineActions(handlers) {
  for (const [name, handler] of Object.entries(handlers)) actions.set(name, handler);
}

/** Starts sending clicks to the registered actions, with one listener on the document. */
export function listenForActions() {
  document.addEventListener('click', (event) => {
    const target = event.target.closest('[data-action]');
    if (!target) return;
    const handler = actions.get(target.dataset.action);
    if (handler) handler(target, event);
    else console.error('No handler for data-action', target.dataset.action);
  });
}
