// The panel's icons. Each is drawn once, as a <symbol id="i-NAME"> in the sprite at the top of
// index.html; icon() shows one with <use>, in the colour of the text around it. Pure; importing
// this module touches nothing.

import { esc } from './format.js';

/** The names of the icons that the sprite in index.html draws. */
export const ICON_NAMES = ['shield', 'warning', 'check', 'cross', 'alert', 'dash', 'arrow-up', 'arrow-down'];

/**
 * Markup for the icon `name`. With a `label` the icon is announced by that label; without one it
 * is decoration and hidden from assistive technology.
 */
export function icon(name, label) {
  const role = label ? `role="img" aria-label="${esc(label)}"` : 'aria-hidden="true"';
  return `<svg class="icon" ${role} focusable="false"><use href="#i-${esc(name)}"></use></svg>`;
}
