// The panel's copy of the server's state (GET /api/state), and the views that render it.

import { api } from './api.js';

/**
 * The state as last loaded; through this live binding the importers always see the latest load.
 * The views change it in place where they act ahead of the server (the selected node, the order).
 */
export let state = {
  nodes: [], rules: [], subscriptions: [], preset_catalog: [], settings: {}, webui: {},
  active: '', auto_select: false, sub_interval_hours: 12,
};

const views = [];

/** Registers `render(state)` to run whenever the state has been loaded. */
export function onStateLoaded(render) {
  views.push(render);
}

/** Loads the state and renders every view; returns false when the server did not answer it. */
export async function loadState() {
  const answer = await api('GET', '/api/state');
  if (!answer.ok) return false;
  state = answer;
  for (const render of views) render(state);
  return true;
}
