'use strict';
// Static safety checks: no network APIs in app code, strict CSP, no external resources.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const read = (f) => fs.readFileSync(path.join(root, f), 'utf8');
const CODE_FILES = ['index.html', 'app.js', 'core.js', 'styles.css'];

test('no network APIs in shipped code', () => {
  const banned = [/\bfetch\s*\(/, /XMLHttpRequest/, /\bWebSocket\b/, /\bEventSource\b/, /sendBeacon/, /RTCPeerConnection/, /importScripts/, /\bnew\s+Worker\b/, /\bimport\s*\(/];
  for (const f of CODE_FILES) {
    const src = read(f);
    for (const re of banned) assert.ok(!re.test(src), `${f} matches ${re}`);
  }
});

test('index.html has strict CSP with connect-src none', () => {
  const html = read('index.html');
  const m = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)"/);
  assert.ok(m, 'CSP meta missing');
  const csp = m[1];
  for (const d of ["default-src 'none'", "connect-src 'none'", "script-src 'self'", "style-src 'self'", "object-src 'none'", "base-uri 'none'", "form-action 'none'", "font-src 'none'"]) {
    assert.ok(csp.includes(d), 'CSP missing ' + d);
  }
  assert.ok(!/unsafe-inline|unsafe-eval|https?:/.test(csp), 'CSP must not allow inline/eval/remote');
});

test('no external URLs, inline scripts, or inline styles', () => {
  const html = read('index.html');
  assert.ok(!/(src|href)="(https?:)?\/\//i.test(html), 'external src/href found');
  assert.ok(!/<script>(?!<\/script>)/.test(html) && !/<script(?![^>]*\bsrc=)[^>]*>/.test(html), 'inline script found');
  assert.ok(!/\sstyle="/.test(html), 'inline style attribute found');
  assert.ok(!/\son[a-z]+="/.test(html), 'inline event handler found');
  const css = read('styles.css');
  assert.ok(!/@import|url\(\s*['"]?https?:/i.test(css), 'external CSS resource found');
});

test('app code does not use innerHTML/eval', () => {
  for (const f of ['app.js', 'core.js']) {
    const src = read(f);
    assert.ok(!/\.innerHTML\s*=|outerHTML\s*=|insertAdjacentHTML|\beval\s*\(|new Function\s*\(/.test(src), f + ' uses unsafe DOM/eval API');
  }
});
