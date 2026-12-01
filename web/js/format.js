// Text helpers shared by the views: escaping, sizes and speeds, latency figures. Pure functions;
// importing this module touches nothing.

const ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

/** `value` as text that is safe in HTML content and in a quoted attribute value. */
export function esc(value) {
  return String(value == null ? '' : value).replace(/[&<>"']/g, (c) => ENTITIES[c]);
}

const UNITS = ['B', 'KB', 'MB', 'GB', 'TB'];

/**
 * A byte count, or bytes per second, in the largest unit that keeps the number at 1 or more:
 * whole bytes below 1 KB, two decimals above (512B, 1.50KB, 3.20GB).
 */
export function humanBytes(n) {
  let value = Number(n) || 0;
  let unit = 0;
  while (value >= 1024 && unit < UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return (unit === 0 ? String(Math.round(value)) : value.toFixed(2)) + UNITS[unit];
}

// A latency from /api/delays: undefined when the node has not been tested, null or a value of 0
// or less when the test timed out, otherwise milliseconds.

/** The class that colours a latency figure: good below 300 ms, mid below 800 ms, bad otherwise. */
export function delayClass(ms) {
  if (ms === undefined) return '';
  if (ms === null || ms <= 0) return 'bad';
  return ms < 300 ? 'good' : ms < 800 ? 'mid' : 'bad';
}

/** The text of a latency figure. */
export function delayText(ms) {
  if (ms === undefined) return '';
  return ms === null || ms <= 0 ? '超时' : ms + 'ms';
}
