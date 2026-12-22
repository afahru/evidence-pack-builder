'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const C = require('../core.js');

/* ---------------- secret detection ---------------- */

test('secret detection: flags known credential patterns', () => {
  const samples = {
    'password-assign': 'login with password=CONTOH',
    'token-assign': 'url ?token=abc123',
    'api-key': 'config api_key: xyz',
    'auth-bearer': 'Authorization: Bearer abcdefghijklmnop',
    'private-key': '-----BEGIN RSA PRIVATE KEY-----\nMIIB...',
    'aws-access-key': 'AKIAABCDEFGHIJKLMNOP',
    'github-token': 'ghp_' + 'a1B2c3D4e5F6g7H8i9J0k1L2',
    'jwt': 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpM',
    'secret-assign': 'client_secret=zzz',
    'url-credentials': 'https://user:pa55@host.example.invalid/'
  };
  for (const [rule, text] of Object.entries(samples)) {
    const ids = C.scanText(text).map((h) => h.ruleId);
    assert.ok(ids.includes(rule), `expected ${rule} for "${text}", got ${JSON.stringify(ids)}`);
  }
});

test('secret detection: flags long credential-like strings', () => {
  const hits = C.scanText('value Zq8xP2mN7vL4kR9tW3yB6cH1jF5gD0sA here');
  assert.ok(hits.some((h) => h.ruleId === 'long-credential'));
});

test('secret detection: also catches OPENSSH private key header and Authorization Basic', () => {
  assert.ok(C.scanText('-----BEGIN OPENSSH PRIVATE KEY-----').length > 0);
  assert.ok(C.scanText('-----BEGIN PRIVATE KEY-----').length > 0);
  assert.ok(C.scanText('authorization: basic dXNlcjpwYXNz').length > 0);
});

test('secret detection: does not flag benign text or SHA-256 digests', () => {
  const benign = [
    'Semua kredensial, cookie, dan header otorisasi dihapus dari bukti',
    'GET /api/orders/[ORDER-ID] returned 200',
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    'The password field was removed from the screenshot',
    'Tokenisasi data dilakukan di lab',
    ''
  ];
  for (const t of benign) assert.deepEqual(C.scanText(t), [], `false positive on "${t}"`);
});

test('secret detection: excerpts are masked, never the full value', () => {
  const secret = 'Zq8xP2mN7vL4kR9tW3yB6cH1jF5gD0sA';
  const hits = C.scanText(secret);
  assert.ok(hits.length > 0);
  for (const h of hits) assert.ok(!h.excerpt.includes(secret));
});

test('secret detection: scanPack reports the field path', () => {
  const p = C.seedPack();
  p.markers[0].location = 'Authorization: Bearer abcdefghijklmnopqrstuvwx';
  const res = C.scanPack(p);
  assert.ok(res.length >= 1);
  assert.match(res[0].path, /Marker MK-001/);
});

test('seed pack contains no secret-like strings', () => {
  assert.deepEqual(C.scanPack(C.seedPack()), []);
});

/* ---------------- export gate ---------------- */

test('export gate: synthetic seed passes', () => {
  const gate = C.evaluateExportGate(C.seedPack());
  assert.equal(gate.ok, true, JSON.stringify(gate.reasons));
  assert.equal(gate.reasons.length, 0);
});

test('export gate: blocks on unredacted marker', () => {
  const p = C.seedPack();
  p.markers[1].status = 'unredacted';
  const gate = C.evaluateExportGate(p);
  assert.equal(gate.ok, false);
  assert.ok(gate.reasons.some((r) => r.kind === 'marker' && r.message.includes('MK-002')));
  assert.throws(() => C.buildMarkdownBundle(p), /Ekspor diblokir/);
});

test('export gate: blocks on pending marker', () => {
  const p = C.seedPack();
  p.markers[0].status = 'pending';
  const gate = C.evaluateExportGate(p);
  assert.equal(gate.ok, false);
  assert.ok(gate.reasons.some((r) => r.kind === 'marker' && r.message.includes('MK-001')));
});

test('export gate: blocks on incomplete checklist item', () => {
  const p = C.seedPack();
  p.checklist[2].done = false;
  const gate = C.evaluateExportGate(p);
  assert.equal(gate.ok, false);
  assert.deepEqual(gate.reasons.map((r) => r.kind), ['checklist']);
  assert.throws(() => C.buildMarkdownBundle(p));
});

test('export gate: blocks on empty checklist', () => {
  const p = C.seedPack();
  p.checklist = [];
  assert.equal(C.evaluateExportGate(p).ok, false);
});

test('export gate: blocks on secret in any field (report, timeline, checklist, hash name)', () => {
  const mutations = [
    (p) => { p.report.summary = 'token=abcd'; },
    (p) => { p.timeline[0].description = 'Authorization: Bearer abcdefghijklmnopqrst'; },
    (p) => { p.checklist[0].text = 'api_key removed?'; },
    (p) => { p.hashes[0].name = 'password=x.txt'; },
    (p) => { p.report.notes = '-----BEGIN EC PRIVATE KEY-----'; }
  ];
  for (const mut of mutations) {
    const p = C.seedPack();
    mut(p);
    const gate = C.evaluateExportGate(p);
    assert.equal(gate.ok, false);
    assert.ok(gate.reasons.some((r) => r.kind === 'secret'));
    assert.throws(() => C.buildMarkdownBundle(p));
  }
});

test('export gate: blocks on broken marker reference', () => {
  const p = C.seedPack();
  p.timeline[0].markerRefs = ['MK-999'];
  const gate = C.evaluateExportGate(p);
  assert.equal(gate.ok, false);
  assert.ok(gate.reasons.some((r) => r.kind === 'reference'));
});

test('blocked demo pack is blocked for all three reasons', () => {
  const gate = C.evaluateExportGate(C.blockedDemoPack());
  const kinds = new Set(gate.reasons.map((r) => r.kind));
  assert.equal(gate.ok, false);
  assert.ok(kinds.has('marker'));
  assert.ok(kinds.has('checklist'));
  assert.ok(kinds.has('secret'));
});

test('JSON export gate: allows work in progress but blocks secrets', () => {
  const wip = C.seedPack();
  wip.markers[0].status = 'pending';
  wip.checklist[0].done = false;
  assert.equal(C.evaluateJsonExportGate(wip).ok, true);
  assert.equal(C.evaluateJsonExportGate(C.blockedDemoPack()).ok, false);
});

/* ---------------- bundle contents ---------------- */

test('markdown bundle: contains report, timeline, markers, checklist and hash manifest', () => {
  const p = C.seedPack();
  const md = C.buildMarkdownBundle(p, '2024-05-02T00:00:00.000Z');
  assert.match(md, /^# IDOR pada endpoint pesanan/);
  assert.match(md, /DATA SINTETIS/);
  for (const section of ['## 1. Ringkasan', '## 2. Dampak', '## 3. Timeline', '## 4. Registri Marker', '## 5. Status Checklist Redaksi', '## 6. Manifest Hash (SHA-256)']) {
    assert.ok(md.includes(section), 'missing ' + section);
  }
  for (const m of p.markers) assert.ok(md.includes('| ' + m.id + ' |'), 'missing marker ' + m.id);
  for (const ev of p.timeline) assert.ok(md.includes(ev.title), 'missing event ' + ev.title);
  assert.ok(md.includes('Progres: **7/7 (100%)**'));
  assert.ok(md.includes('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  contoh-request.txt'));
  assert.ok(md.includes('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  kosong.log'));
  assert.ok(md.includes('2024-05-02T00:00:00.000Z'));
  assert.deepEqual(C.scanText(md), [], 'bundle itself must not contain secret-like strings');
});

test('markdown bundle: timeline section is chronological even if manual order differs', () => {
  const p = C.seedPack();
  p.timeline = C.moveEvent(p.timeline, 'ev-seed-5', -4); // move last to first manually
  const md = C.buildMarkdownBundle(p, '2024-05-02T00:00:00.000Z');
  const first = md.indexOf('Lab lokal disiapkan');
  const last = md.indexOf('Bukti di-hash');
  assert.ok(first > 0 && last > first);
});

test('markdown bundle: never includes file contents or unknown fields', () => {
  const p = C.seedPack();
  p.hashes[0].content = 'SUPER-SECRET-FILE-BODY';
  p.hashes[0].data = 'RAW-BYTES';
  // Use sanitized pack as the app does; even raw, the builder only reads known fields.
  const mdRaw = C.buildMarkdownBundle(p, '2024-05-02T00:00:00.000Z');
  assert.ok(!mdRaw.includes('SUPER-SECRET-FILE-BODY'));
  assert.ok(!mdRaw.includes('RAW-BYTES'));
  const clean = C.sanitizePack(p).pack;
  assert.deepEqual(Object.keys(clean.hashes[0]).sort(), ['id', 'lastModified', 'name', 'sha256', 'size', 'type']);
  assert.ok(!C.serializePack(p).includes('SUPER-SECRET-FILE-BODY'));
});

test('markdown bundle: escapes table-breaking and HTML characters', () => {
  const p = C.seedPack();
  p.markers[0].label = 'a|b <script>';
  const md = C.buildMarkdownBundle(p, '2024-05-02T00:00:00.000Z');
  assert.ok(md.includes('a\\|b \\<script\\>'));
  assert.ok(!md.includes('<script>'));
});

test('bundle filename is a safe slug', () => {
  assert.equal(C.bundleFilename({ report: { title: 'IDOR / Pesanan!!' } }, '2024-05-02T10:00:00Z'), 'idor-pesanan-2024-05-02.md');
  assert.equal(C.bundleFilename({ report: { title: '' } }, '2024-05-02T10:00:00Z'), 'evidence-pack-2024-05-02.md');
});

/* ---------------- SHA-256 ---------------- */

test('sha256: NIST / well-known test vectors', async () => {
  assert.equal(await C.sha256Hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(await C.sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(await C.sha256Hex('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'), '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
  assert.equal(await C.sha256Hex(new Uint8Array(1000000).fill(0x61)), 'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0');
});

test('sha256: hashFileMetadata returns metadata only, never contents', async () => {
  const body = 'abc';
  const file = new File([body], 'contoh.txt', { type: 'text/plain', lastModified: 1714557000000 });
  const meta = await C.hashFileMetadata(file, undefined, () => 'h-test');
  assert.deepEqual(meta, {
    id: 'h-test', name: 'contoh.txt', size: 3, type: 'text/plain', lastModified: 1714557000000,
    sha256: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
  });
  assert.ok(!JSON.stringify(meta).includes('"abc"'));
});

test('sha256: rejects non-file input', async () => {
  await assert.rejects(() => C.hashFileMetadata({ name: 'x' }));
});

/* ---------------- markers ---------------- */

test('marker validation: rejects duplicate IDs (case-insensitive) when adding', () => {
  const markers = C.seedPack().markers;
  const errs = C.validateMarker({ id: 'mk-001', label: 'Dup', type: 'other', status: 'pending' }, markers, null);
  assert.ok(errs.some((e) => e.includes('sudah dipakai')));
});

test('marker validation: editing a marker may keep its own ID but not take another', () => {
  const markers = C.seedPack().markers;
  assert.deepEqual(C.validateMarker({ id: 'MK-001', label: 'x', type: 'other', status: 'redacted' }, markers, 'MK-001'), []);
  const errs = C.validateMarker({ id: 'MK-002', label: 'x', type: 'other', status: 'redacted' }, markers, 'MK-001');
  assert.ok(errs.some((e) => e.includes('sudah dipakai')));
});

test('marker validation: format, label and enum checks', () => {
  assert.ok(C.validateMarker({ id: 'X-1', label: 'a', type: 'other', status: 'pending' }, [], null).some((e) => e.includes('Format')));
  assert.ok(C.validateMarker({ id: 'MK-010', label: ' ', type: 'other', status: 'pending' }, [], null).some((e) => e.includes('Label')));
  assert.ok(C.validateMarker({ id: 'MK-010', label: 'a', type: 'nope', status: 'pending' }, [], null).some((e) => e.includes('Tipe')));
  assert.ok(C.validateMarker({ id: 'MK-010', label: 'a', type: 'other', status: 'nope' }, [], null).some((e) => e.includes('Status')));
  assert.deepEqual(C.validateMarker({ id: 'MK-010', label: 'a', type: 'other', status: 'pending' }, [], null), []);
});

test('marker helpers: duplicates, next ID, search/filter', () => {
  assert.deepEqual(C.findDuplicateMarkerIds([{ id: 'MK-001' }, { id: 'mk-001' }, { id: 'MK-002' }]), ['MK-001']);
  assert.equal(C.nextMarkerId(C.seedPack().markers), 'MK-006');
  assert.equal(C.nextMarkerId([]), 'MK-001');
  const ms = C.seedPack().markers;
  assert.deepEqual(C.filterMarkers(ms, 'screenshot').map((m) => m.id), ['MK-004']);
  ms[1].status = 'pending';
  assert.deepEqual(C.filterMarkers(ms, '', 'pending').map((m) => m.id), ['MK-002']);
});

test('sanitizePack drops duplicate markers and unknown fields', () => {
  const p = C.seedPack();
  p.markers.push({ id: 'MK-001', label: 'dup', type: 'other', status: 'redacted' });
  p.evil = 'x';
  const res = C.sanitizePack(p);
  assert.equal(res.pack.markers.length, 5);
  assert.equal(res.pack.evil, undefined);
  assert.ok(res.warnings.some((w) => w.includes('ganda')));
});

/* ---------------- timeline ---------------- */

test('timeline: sortTimeline orders chronologically and does not mutate input', () => {
  const evs = [
    { id: 'c', time: '2024-01-03T00:00', title: 'C', order: 0 },
    { id: 'a', time: '2024-01-01T00:00', title: 'A', order: 1 },
    { id: 'b', time: '2024-01-02T00:00:30', title: 'B', order: 2 }
  ];
  const copy = JSON.parse(JSON.stringify(evs));
  assert.deepEqual(C.sortTimeline(evs).map((e) => e.id), ['a', 'b', 'c']);
  assert.deepEqual(evs, copy);
});

test('timeline: equal timestamps fall back to manual order', () => {
  const evs = [
    { id: 'x', time: '2024-01-01T10:00', title: 'Z', order: 2 },
    { id: 'y', time: '2024-01-01T10:00:00', title: 'A', order: 1 }
  ];
  assert.deepEqual(C.sortTimeline(evs).map((e) => e.id), ['y', 'x']);
});

test('timeline: moveEvent reorders manually and renumbers', () => {
  const evs = [
    { id: 'a', order: 0, time: '2024-01-01T00:00' },
    { id: 'b', order: 1, time: '2024-01-01T00:00' },
    { id: 'c', order: 2, time: '2024-01-01T00:00' }
  ];
  const up = C.moveEvent(evs, 'c', -1);
  assert.deepEqual(up.map((e) => e.id), ['a', 'c', 'b']);
  assert.deepEqual(up.map((e) => e.order), [0, 1, 2]);
  assert.deepEqual(C.moveEvent(evs, 'a', -1).map((e) => e.id), ['a', 'b', 'c'], 'out of range is a no-op');
  assert.equal(evs[2].order, 2, 'input not mutated');
});

test('timeline: event validation', () => {
  assert.ok(C.validateEvent({ time: '', title: 'x' }).length === 1);
  assert.ok(C.validateEvent({ time: '2024-01-01T10:00', title: '' }).length === 1);
  assert.deepEqual(C.validateEvent({ time: '2024-01-01T10:00', title: 'ok' }), []);
  assert.equal(C.normalizeTime('2024-01-01T10:00'), '2024-01-01T10:00:00');
  assert.equal(C.normalizeTime('garbage'), null);
});

/* ---------------- checklist ---------------- */

test('checklist progress percentage', () => {
  assert.deepEqual(C.checklistProgress([{ done: true }, { done: false }, { done: true }]), { total: 3, done: 2, remaining: 1, percent: 67 });
  assert.deepEqual(C.checklistProgress([]), { total: 0, done: 0, remaining: 0, percent: 0 });
});
