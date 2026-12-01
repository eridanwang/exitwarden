// The panel's files as they are served: what the Content Security Policy allows, the hooks that
// tests rely on, and icons drawn as SVG.

import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';

const WEB = new URL('../../web/', import.meta.url);
const read = (path) => readFileSync(new URL(path, WEB), 'utf8');
const html = read('index.html');
const css = read('style.css');
const modules = Object.fromEntries(readdirSync(new URL('js/', WEB)).filter((f) => f.endsWith('.js'))
  .map((f) => [f, read('js/' + f)]));
const scripts = Object.values(modules).join('\n');

test('index.html loads js/main.js as a module and no other script', () => {
  assert.deepEqual(html.match(/<script\b[^>]*>/g), ['<script type="module" src="/js/main.js">']);
  assert.match(html, /<script type="module" src="\/js\/main.js"><\/script>/);
});

test('no inline script or style, in the page or in markup the modules build', () => {
  for (const [name, text] of [['index.html', html], ...Object.entries(modules)]) {
    assert.doesNotMatch(text, /\son[a-z]+\s*=\s*["'`$]/i, `${name}: inline event handler`);
    assert.doesNotMatch(text, /\sstyle\s*=\s*["'`$]/i, `${name}: style attribute`);
    assert.doesNotMatch(text, /<style\b/i, `${name}: style element`);
    assert.doesNotMatch(text, /javascript:/i, `${name}: javascript: URL`);
    assert.doesNotMatch(text, /setAttribute\(\s*['"](style|on[a-z]+)['"]/i, `${name}: style or handler attribute`);
  }
  assert.doesNotMatch(scripts, /\beval\(|new Function\(|set(Timeout|Interval)\(\s*['"`]/, 'code built from strings');
});

test('the modules put nothing on the global object', () => {
  assert.doesNotMatch(scripts, /\b(window|globalThis|self)\s*(\.\s*[\w$]+|\[[^\]]+\])\s*=[^=]/);
  for (const [name, text] of Object.entries(modules)) {
    assert.doesNotMatch(text, /^\s*var\s/m, `${name}: var`);
  }
});

test('the hooks of the lab and of tests/web/run_browser.py are in the page', () => {
  for (const id of ['login', 'login-pw', 'login-err', 'app', 'node-list', 'st-mihomo', 'st-ip', 'st-guard',
    'preset-list', 'set-killswitch', 'selftest-out', 'btn-selftest']) {
    assert.match(html, new RegExp(`\\sid="${id}"`), id);
  }
  for (const tab of ['nodes', 'rules', 'traffic', 'settings', 'tools']) {
    assert.match(html, new RegExp(`<button class="tab[^"]*" data-tab="${tab}">`), tab);
    assert.match(html, new RegExp(`<section id="tab-${tab}" class="tab-pane`), tab);
  }
  assert.match(html, /<div id="login"[^>]*>\s*<form\b/);
});

test('the mux switch is gone', () => {
  assert.doesNotMatch(html, /set-mux/);
  assert.doesNotMatch(scripts, /mux/);
});

test('icons are SVG symbols, and no emoji or symbol character stands in for one', () => {
  const symbols = [...html.matchAll(/<symbol id="i-([a-z-]+)"/g)].map((m) => m[1]);
  return import('../../web/js/icons.js').then(({ ICON_NAMES }) => {
    assert.deepEqual([...symbols].sort(), [...ICON_NAMES].sort());
    const used = [...html.matchAll(/href="#i-([a-z-]+)"/g), ...scripts.matchAll(/icon\('([a-z-]+)'/g)].map((m) => m[1]);
    for (const name of used) assert.ok(ICON_NAMES.includes(name), name);
    for (const [name, text] of [['index.html', html], ['style.css', css], ...Object.entries(modules)]) {
      assert.doesNotMatch(text, /[\p{Extended_Pictographic}\ufe0f\u2713\u2717\u2718\u00d7]/u, name);
    }
  });
});

test('the stylesheet does not hide text to draw other text in its place', () => {
  assert.doesNotMatch(css, /font-size:\s*0\s*[;}]/);
  assert.doesNotMatch(css, /content:\s*"[^"]*[a-z\u4e00-\u9fff]{2,}/i);
});

test('the pure modules load without a DOM', async () => {
  assert.equal(typeof document, 'undefined');
  for (const name of ['format', 'classify', 'presets', 'nodefields', 'settingfields', 'icons', 'inspect']) {
    await import(`../../web/js/${name}.js`);
  }
});
