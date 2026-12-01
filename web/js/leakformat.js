// What the leak block on the tools tab shows: the rows of a self-test result, the kill switch's
// gate history and pause, and the pause length a user typed. Pure; importing this module touches
// nothing.

import { esc } from './format.js';
import { icon } from './icons.js';

const CHECK_ICONS = {
  ok: ['check', '通过'], warn: ['alert', '警告'], fail: ['cross', '失败'], skip: ['dash', '跳过'],
};

/** Markup for a self-test result ({checks, summary}): the counts, then one row per check. */
export function checkRows(result) {
  const summary = result.summary || {};
  const count = (key) => Number(summary[key]) || 0;
  const rows = (result.checks || []).map((c) => {
    const [name, label] = CHECK_ICONS[c.status] || ['alert', c.status];
    return `<div class="st-row ${esc(c.status)}"><span class="st-dot">${icon(name, label)}</span>`
      + `<span class="st-label">${esc(c.label)}</span>`
      + `<span class="st-detail muted small">${esc(c.detail || '')}</span></div>`;
  }).join('');
  return `<div class="st-summary">通过 ${count('ok')} · 警告 ${count('warn')} · 失败 ${count('fail')}`
    + ` · 跳过 ${count('skip')}</div>` + rows;
}

const GATE_NAMES = { open: '放行', blocked: '已断网', paused: '已暂停', unknown: '未知' };
const GATE_ROWS = { open: ['ok', 'check'], blocked: ['fail', 'cross'], paused: ['warn', 'alert'] };

/** The name of a gate state (open, blocked, paused, unknown) as the panel shows it. */
export function gateName(state) {
  return GATE_NAMES[state] || state || GATE_NAMES.unknown;
}

/** An epoch time in seconds as local "YYYY-MM-DD HH:MM:SS". */
export function clock(seconds) {
  const d = new Date(Number(seconds) * 1000);
  const two = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} `
    + `${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
}

/** Markup for the gate's history, newest first, as GET /api/killswitch/history sends it. */
export function historyRows(entries) {
  if (!entries || !entries.length) return '<div class="muted small">还没有闸门变化记录</div>';
  return entries.map((e) => {
    const [kind, name] = GATE_ROWS[e.to] || ['skip', 'dash'];
    return `<div class="st-row ${kind}"><span class="st-dot">${icon(name, gateName(e.to))}</span>`
      + `<span class="st-label">${esc(clock(e.time))}</span>`
      + `<span class="st-detail muted small">${esc(gateName(e.from))} → ${esc(gateName(e.to))}：`
      + `${esc(e.reason || '')}</span></div>`;
  }).join('');
}

/** The pause as one line: until when it lasts, or that there is none. */
export function pauseText(pausedUntil) {
  return pausedUntil ? `已暂停，至 ${clock(pausedUntil).slice(11, 16)} 自动恢复` : '未暂停';
}

/** The exit IP the watchdog saw last, as a short note; '' before the first lookup. */
export function exitIpText(record) {
  return record && record.ip ? ` · 最近出口 IP：${record.ip}（${clock(record.checked).slice(5, 16)}）` : '';
}

/** The pause length typed into the field, as whole minutes from 1 to 1440; null when it is none. */
export function pauseMinutes(text) {
  const value = Number(String(text).trim());
  return Number.isInteger(value) && value >= 1 && value <= 1440 ? value : null;
}
