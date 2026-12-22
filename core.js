/*
 * evidence-pack-builder — core logic (pure functions, no DOM, no network).
 * Works in the browser (window.EPBCore) and in Node (module.exports) for tests.
 */
(function (root, factory) {
  'use strict';
  const api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  } else {
    root.EPBCore = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const SCHEMA = 'evidence-pack-builder/v1';
  const MARKER_ID_RE = /^MK-\d{3,6}$/;
  const TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2})?$/;
  const SHA256_RE = /^[a-f0-9]{64}$/;
  const REDACTION_STATUSES = ['unredacted', 'pending', 'redacted'];
  const MARKER_TYPES = ['endpoint', 'parameter', 'header', 'screenshot', 'log', 'request', 'response', 'identifier', 'other'];
  const SEVERITIES = ['informational', 'low', 'medium', 'high', 'critical'];

  const LIMITS = { short: 200, long: 5000 };

  /* ------------------------------------------------------------------ */
  /* Secret detection                                                    */
  /* ------------------------------------------------------------------ */

  const SECRET_RULES = [
    { id: 'password-assign', label: 'Penetapan password (password=/pwd:)', re: /\b(?:password|passwd|pwd|pass)\s*[:=]/i },
    { id: 'token-assign', label: 'Penetapan token (token=)', re: /\b(?:access[_-]?|refresh[_-]?|auth[_-]?|session[_-]?|id[_-]?)?token\s*[:=]/i },
    { id: 'secret-assign', label: 'Penetapan secret (secret=/client_secret=)', re: /\b(?:client[_-]?)?secret\s*[:=]/i },
    { id: 'api-key', label: 'API key (api_key / apikey / api-key)', re: /\bapi[_-]?key\b|\bapi\s+key\s*[:=]/i },
    { id: 'auth-bearer', label: 'Header Authorization: Bearer', re: /authorization\s*:\s*(?:bearer|basic|token)\b/i },
    { id: 'bearer-token', label: 'Token Bearer', re: /\bbearer\s+[A-Za-z0-9\-._~+/]{12,}=*/i },
    { id: 'private-key', label: 'Header private key (-----BEGIN ... PRIVATE KEY-----)', re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/ },
    { id: 'aws-access-key', label: 'AWS access key ID', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
    { id: 'github-token', label: 'Token GitHub', re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
    { id: 'slack-token', label: 'Token Slack', re: /\bxox[abposr]-[A-Za-z0-9-]{10,}/ },
    { id: 'jwt', label: 'JSON Web Token (JWT)', re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/ },
    { id: 'cookie-session', label: 'Cookie sesi (Cookie: / Set-Cookie:)', re: /\b(?:set-)?cookie\s*:\s*[^\s=]+=[^\s;]{8,}/i },
    { id: 'url-credentials', label: 'Kredensial di URL (user:pass@host)', re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@/i }
  ];

  // Hex digests (md5/sha1/sha256/sha512) are legitimate evidence identifiers.
  const HEX_DIGEST_RE = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})$/i;

  function looksLikeCredential(tok) {
    if (tok.length < 32) return false;
    if (HEX_DIGEST_RE.test(tok)) return false;
    const hasUpper = /[A-Z]/.test(tok);
    const hasLower = /[a-z]/.test(tok);
    const hasDigit = /[0-9]/.test(tok);
    if (!(hasUpper && hasLower && hasDigit)) return false;
    // Require reasonable character diversity (avoid "AAAA...a1").
    const unique = new Set(tok).size;
    return unique >= 12;
  }

  /**
   * Scan a single string. Returns an array of {ruleId, label, excerpt}.
   */
  function scanText(text) {
    if (typeof text !== 'string' || text.length === 0) return [];
    const findings = [];
    for (const rule of SECRET_RULES) {
      const m = rule.re.exec(text);
      if (m) findings.push({ ruleId: rule.id, label: rule.label, excerpt: maskExcerpt(m[0]) });
    }
    const tokens = text.match(/[A-Za-z0-9+/=_\-]{32,}/g) || [];
    for (const tok of tokens) {
      if (looksLikeCredential(tok)) {
        findings.push({ ruleId: 'long-credential', label: 'String panjang mirip kredensial', excerpt: maskExcerpt(tok) });
        break;
      }
    }
    return findings;
  }

  function maskExcerpt(s) {
    const str = String(s);
    if (str.length <= 8) return str.slice(0, 3) + '…';
    return str.slice(0, 6) + '…(' + str.length + ' karakter)';
  }

  /**
   * Yield every user-editable text field of a pack with a human-readable path.
   * Hash digests are excluded (they are hex and expected), file names are included.
   */
  function textFields(pack) {
    const out = [];
    const p = pack || {};
    const r = p.report || {};
    ['title', 'program', 'researcher', 'summary', 'impact', 'notes'].forEach(function (k) {
      if (typeof r[k] === 'string') out.push({ path: 'Laporan › ' + k, value: r[k] });
    });
    (p.timeline || []).forEach(function (ev, i) {
      const where = 'Timeline #' + (i + 1) + ' (' + (ev.title || 'tanpa judul') + ')';
      ['time', 'title', 'description', 'source'].forEach(function (k) {
        if (typeof ev[k] === 'string') out.push({ path: where + ' › ' + k, value: ev[k] });
      });
    });
    (p.markers || []).forEach(function (mk) {
      const where = 'Marker ' + (mk.id || '?');
      ['id', 'label', 'location'].forEach(function (k) {
        if (typeof mk[k] === 'string') out.push({ path: where + ' › ' + k, value: mk[k] });
      });
    });
    (p.checklist || []).forEach(function (it, i) {
      if (typeof it.text === 'string') out.push({ path: 'Checklist #' + (i + 1) + ' › text', value: it.text });
    });
    (p.hashes || []).forEach(function (h, i) {
      ['name', 'type'].forEach(function (k) {
        if (typeof h[k] === 'string') out.push({ path: 'Hash #' + (i + 1) + ' › ' + k, value: h[k] });
      });
    });
    return out;
  }

  /** Scan the whole pack. Returns [{path, ruleId, label, excerpt}]. */
  function scanPack(pack) {
    const results = [];
    for (const f of textFields(pack)) {
      for (const hit of scanText(f.value)) {
        results.push(Object.assign({ path: f.path }, hit));
      }
    }
    return results;
  }

  /* ------------------------------------------------------------------ */
  /* Markers                                                             */
  /* ------------------------------------------------------------------ */

  function normalizeMarkerId(id) {
    return String(id || '').trim().toUpperCase();
  }

  /**
   * Validate a marker against the registry.
   * @param {object} marker candidate marker
   * @param {object[]} markers existing registry
   * @param {string|null} originalId id being edited (null when adding)
   * @returns {string[]} error messages (empty when valid)
   */
  function validateMarker(marker, markers, originalId) {
    const errors = [];
    const id = normalizeMarkerId(marker && marker.id);
    if (!id) errors.push('ID marker wajib diisi.');
    else if (!MARKER_ID_RE.test(id)) errors.push('Format ID harus MK-001 (MK- diikuti 3–6 digit).');
    const orig = originalId ? normalizeMarkerId(originalId) : null;
    if (id && (markers || []).some(function (m) { return normalizeMarkerId(m.id) === id && normalizeMarkerId(m.id) !== orig; })) {
      errors.push('ID ' + id + ' sudah dipakai marker lain.');
    }
    if (!marker || !String(marker.label || '').trim()) errors.push('Label wajib diisi.');
    if (marker && String(marker.label || '').length > LIMITS.short) errors.push('Label maksimal ' + LIMITS.short + ' karakter.');
    if (marker && MARKER_TYPES.indexOf(marker.type) === -1) errors.push('Tipe marker tidak dikenal.');
    if (marker && REDACTION_STATUSES.indexOf(marker.status) === -1) errors.push('Status redaksi tidak dikenal.');
    if (marker && String(marker.location || '').length > LIMITS.long) errors.push('Catatan lokasi terlalu panjang.');
    return errors;
  }

  function findDuplicateMarkerIds(markers) {
    const seen = new Map();
    const dups = new Set();
    (markers || []).forEach(function (m) {
      const id = normalizeMarkerId(m.id);
      if (seen.has(id)) dups.add(id);
      seen.set(id, true);
    });
    return Array.from(dups);
  }

  function nextMarkerId(markers) {
    let max = 0;
    (markers || []).forEach(function (m) {
      const mm = /^MK-(\d+)$/.exec(normalizeMarkerId(m.id));
      if (mm) max = Math.max(max, parseInt(mm[1], 10));
    });
    return 'MK-' + String(max + 1).padStart(3, '0');
  }

  function filterMarkers(markers, query, status) {
    const q = String(query || '').trim().toLowerCase();
    return (markers || []).filter(function (m) {
      if (status && status !== 'all' && m.status !== status) return false;
      if (!q) return true;
      return [m.id, m.label, m.type, m.location, m.status].some(function (v) {
        return String(v || '').toLowerCase().indexOf(q) !== -1;
      });
    });
  }

  /* ------------------------------------------------------------------ */
  /* Timeline                                                            */
  /* ------------------------------------------------------------------ */

  function normalizeTime(t) {
    const s = String(t || '').trim();
    if (!TIME_RE.test(s)) return null;
    return s.length === 16 ? s + ':00' : s;
  }

  function validateEvent(ev) {
    const errors = [];
    if (!normalizeTime(ev && ev.time)) errors.push('Waktu wajib diisi dengan format YYYY-MM-DDTHH:MM.');
    if (!ev || !String(ev.title || '').trim()) errors.push('Judul event wajib diisi.');
    if (ev && String(ev.title || '').length > LIMITS.short) errors.push('Judul maksimal ' + LIMITS.short + ' karakter.');
    if (ev && String(ev.description || '').length > LIMITS.long) errors.push('Deskripsi terlalu panjang.');
    if (ev && String(ev.source || '').length > LIMITS.short) errors.push('Label sumber terlalu panjang.');
    return errors;
  }

  /** Chronological order; ties broken by manual order, then title. Non-mutating. */
  function sortTimeline(events) {
    return (events || []).slice().sort(function (a, b) {
      const ta = normalizeTime(a.time) || '';
      const tb = normalizeTime(b.time) || '';
      if (ta < tb) return -1;
      if (ta > tb) return 1;
      const oa = typeof a.order === 'number' ? a.order : 0;
      const ob = typeof b.order === 'number' ? b.order : 0;
      if (oa !== ob) return oa - ob;
      return String(a.title || '').localeCompare(String(b.title || ''));
    });
  }

  /** Manual order (by `order` field). Non-mutating. */
  function manualTimeline(events) {
    return (events || []).slice().sort(function (a, b) { return (a.order || 0) - (b.order || 0); });
  }

  /** Move an event up (-1) or down (+1) in manual order. Returns a new array with re-numbered `order`. */
  function moveEvent(events, id, delta) {
    const list = manualTimeline(events).map(function (e) { return Object.assign({}, e); });
    const idx = list.findIndex(function (e) { return e.id === id; });
    const target = idx + delta;
    if (idx === -1 || target < 0 || target >= list.length) {
      return list.map(function (e, i) { e.order = i; return e; });
    }
    const tmp = list[idx]; list[idx] = list[target]; list[target] = tmp;
    return list.map(function (e, i) { e.order = i; return e; });
  }

  /* ------------------------------------------------------------------ */
  /* Checklist                                                           */
  /* ------------------------------------------------------------------ */

  function checklistProgress(items) {
    const total = (items || []).length;
    const done = (items || []).filter(function (i) { return i.done; }).length;
    return { total: total, done: done, remaining: total - done, percent: total === 0 ? 0 : Math.round((done / total) * 100) };
  }

  /* ------------------------------------------------------------------ */
  /* Hashing (Web Crypto)                                                */
  /* ------------------------------------------------------------------ */

  function getSubtle(subtle) {
    const s = subtle || (globalThis.crypto && globalThis.crypto.subtle);
    if (!s) throw new Error('Web Crypto (crypto.subtle) tidak tersedia. Gunakan browser modern atau localhost/file.');
    return s;
  }

  function bufferToHex(buf) {
    const bytes = new Uint8Array(buf);
    let hex = '';
    for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, '0');
    return hex;
  }

  /** SHA-256 of an ArrayBuffer / TypedArray / string (UTF-8). Returns lowercase hex. */
  async function sha256Hex(data, subtle) {
    let bytes = data;
    if (typeof data === 'string') bytes = new TextEncoder().encode(data);
    const digest = await getSubtle(subtle).digest('SHA-256', bytes);
    return bufferToHex(digest);
  }

  /**
   * Hash a File/Blob and return METADATA ONLY. The file bytes are read into a
   * local variable, digested and dropped; they are never returned or stored.
   */
  async function hashFileMetadata(file, subtle, idFn) {
    if (!file || typeof file.arrayBuffer !== 'function') throw new Error('Objek file tidak valid.');
    let buf = await file.arrayBuffer();
    const hash = await sha256Hex(buf, subtle);
    buf = null; // drop reference to contents
    return {
      id: (idFn || uid)('h'),
      name: String(file.name || 'tanpa-nama').slice(0, LIMITS.short),
      size: Number(file.size) || 0,
      type: String(file.type || 'application/octet-stream').slice(0, 100),
      lastModified: Number(file.lastModified) || 0,
      sha256: hash
    };
  }

  /* ------------------------------------------------------------------ */
  /* Export gate                                                         */
  /* ------------------------------------------------------------------ */

  /**
   * Evaluate whether the markdown bundle may be exported.
   * @returns {{ok:boolean, reasons:{kind:string, message:string}[], secrets:object[]}}
   */
  function evaluateExportGate(pack) {
    const reasons = [];
    const p = pack || {};
    const markers = p.markers || [];
    const ids = new Set(markers.map(function (m) { return normalizeMarkerId(m.id); }));

    markers.forEach(function (m) {
      if (m.status !== 'redacted') {
        reasons.push({ kind: 'marker', message: 'Marker ' + m.id + ' (' + (m.label || '') + ') berstatus "' + statusLabel(m.status) + '" — harus "Sudah diredaksi".' });
      }
    });
    findDuplicateMarkerIds(markers).forEach(function (id) {
      reasons.push({ kind: 'marker', message: 'ID marker ganda: ' + id + '.' });
    });

    const items = p.checklist || [];
    if (items.length === 0) reasons.push({ kind: 'checklist', message: 'Checklist redaksi kosong.' });
    items.forEach(function (it) {
      if (!it.done) reasons.push({ kind: 'checklist', message: 'Item checklist belum selesai: "' + it.text + '".' });
      if (it.markerId && !ids.has(normalizeMarkerId(it.markerId))) {
        reasons.push({ kind: 'reference', message: 'Item checklist "' + it.text + '" merujuk marker tidak dikenal ' + it.markerId + '.' });
      }
    });

    (p.timeline || []).forEach(function (ev) {
      (ev.markerRefs || []).forEach(function (ref) {
        if (!ids.has(normalizeMarkerId(ref))) {
          reasons.push({ kind: 'reference', message: 'Event "' + ev.title + '" merujuk marker tidak dikenal ' + ref + '.' });
        }
      });
    });

    const secrets = scanPack(p);
    secrets.forEach(function (s) {
      reasons.push({ kind: 'secret', message: 'Kemungkinan rahasia di ' + s.path + ': ' + s.label + ' [' + s.excerpt + '].' });
    });

    return { ok: reasons.length === 0, reasons: reasons, secrets: secrets };
  }

  /** Gate for pack JSON export: only the secret scan blocks (work-in-progress allowed). */
  function evaluateJsonExportGate(pack) {
    const secrets = scanPack(pack);
    return {
      ok: secrets.length === 0,
      reasons: secrets.map(function (s) { return { kind: 'secret', message: 'Kemungkinan rahasia di ' + s.path + ': ' + s.label + ' [' + s.excerpt + '].' }; }),
      secrets: secrets
    };
  }

  /* ------------------------------------------------------------------ */
  /* Markdown bundle                                                     */
  /* ------------------------------------------------------------------ */

  function statusLabel(s) {
    return { unredacted: 'Belum diredaksi', pending: 'Menunggu', redacted: 'Sudah diredaksi' }[s] || String(s);
  }

  function mdInline(s) {
    return String(s == null ? '' : s).replace(/\r?\n/g, ' ').replace(/([\\`*_{}\[\]<>#|])/g, '\\$1').trim();
  }

  function mdCell(s) {
    const v = mdInline(s);
    return v === '' ? '—' : v;
  }

  function mdBlock(s) {
    // Preserve paragraphs but neutralise HTML and leading markdown control chars.
    return String(s == null ? '' : s)
      .split(/\r?\n/)
      .map(function (line) { return line.replace(/[<>]/g, function (c) { return c === '<' ? '&lt;' : '&gt;'; }); })
      .join('\n')
      .trim();
  }

  function formatBytes(n) {
    const v = Number(n) || 0;
    if (v < 1024) return v + ' B';
    if (v < 1024 * 1024) return (v / 1024).toFixed(1) + ' KiB';
    if (v < 1024 * 1024 * 1024) return (v / (1024 * 1024)).toFixed(1) + ' MiB';
    return (v / (1024 * 1024 * 1024)).toFixed(2) + ' GiB';
  }

  function isoOrDash(ms) {
    const n = Number(ms);
    if (!n) return '—';
    try { return new Date(n).toISOString(); } catch (e) { return '—'; }
  }

  /**
   * Build the markdown bundle. Throws if the gate does not pass, so callers can
   * never produce a bundle from a blocked state.
   */
  function buildMarkdownBundle(pack, nowIso) {
    const gate = evaluateExportGate(pack);
    if (!gate.ok) {
      const err = new Error('Ekspor diblokir: ' + gate.reasons.length + ' alasan.');
      err.gate = gate;
      throw err;
    }
    const p = pack;
    const r = p.report || {};
    const generated = nowIso || new Date().toISOString();
    const L = [];
    const markerLabel = new Map((p.markers || []).map(function (m) { return [normalizeMarkerId(m.id), m.label]; }));

    L.push('# ' + mdInline(r.title || 'Evidence Pack'));
    L.push('');
    L.push('> **DATA SINTETIS** — Bundel ini disusun dengan evidence-pack-builder secara offline. Tidak berisi isi file, kredensial, atau rahasia asli. Tidak ada target yang dihubungi.');
    L.push('');
    L.push('| Bidang | Nilai |');
    L.push('| --- | --- |');
    L.push('| Program | ' + mdCell(r.program) + ' |');
    L.push('| Peneliti (alias) | ' + mdCell(r.researcher) + ' |');
    L.push('| Severity | ' + mdCell(r.severity) + ' |');
    L.push('| Dibuat | ' + mdCell(generated) + ' |');
    L.push('| Skema | ' + SCHEMA + ' |');
    L.push('');
    L.push('## 1. Ringkasan');
    L.push('');
    L.push(mdBlock(r.summary) || '_Tidak ada ringkasan._');
    L.push('');
    L.push('## 2. Dampak');
    L.push('');
    L.push(mdBlock(r.impact) || '_Tidak ada uraian dampak._');
    L.push('');
    if (r.notes && String(r.notes).trim()) {
      L.push('### Catatan');
      L.push('');
      L.push(mdBlock(r.notes));
      L.push('');
    }

    L.push('## 3. Timeline');
    L.push('');
    const tl = sortTimeline(p.timeline || []);
    if (tl.length === 0) {
      L.push('_Tidak ada event._');
    } else {
      L.push('| # | Waktu | Judul | Sumber | Marker |');
      L.push('| --- | --- | --- | --- | --- |');
      tl.forEach(function (ev, i) {
        L.push('| ' + (i + 1) + ' | ' + mdCell(normalizeTime(ev.time)) + ' | ' + mdCell(ev.title) + ' | ' + mdCell(ev.source) + ' | ' + mdCell((ev.markerRefs || []).join(', ')) + ' |');
      });
      L.push('');
      tl.forEach(function (ev, i) {
        L.push('### 3.' + (i + 1) + ' ' + mdInline(ev.title) + ' — ' + mdInline(normalizeTime(ev.time)));
        L.push('');
        if (ev.source) L.push('- Sumber: ' + mdInline(ev.source));
        if ((ev.markerRefs || []).length) {
          L.push('- Marker: ' + ev.markerRefs.map(function (ref) {
            return mdInline(ref) + ' (' + mdInline(markerLabel.get(normalizeMarkerId(ref)) || '') + ')';
          }).join(', '));
        }
        if (ev.source || (ev.markerRefs || []).length) L.push('');
        L.push(mdBlock(ev.description) || '_Tanpa deskripsi._');
        L.push('');
      });
    }
    L.push('');

    L.push('## 4. Registri Marker');
    L.push('');
    const mks = (p.markers || []).slice().sort(function (a, b) { return normalizeMarkerId(a.id).localeCompare(normalizeMarkerId(b.id)); });
    if (mks.length === 0) {
      L.push('_Tidak ada marker._');
    } else {
      L.push('| ID | Label | Tipe | Lokasi | Status redaksi |');
      L.push('| --- | --- | --- | --- | --- |');
      mks.forEach(function (m) {
        L.push('| ' + mdCell(m.id) + ' | ' + mdCell(m.label) + ' | ' + mdCell(m.type) + ' | ' + mdCell(m.location) + ' | ' + mdCell(statusLabel(m.status)) + ' |');
      });
    }
    L.push('');

    L.push('## 5. Status Checklist Redaksi');
    L.push('');
    const prog = checklistProgress(p.checklist || []);
    L.push('Progres: **' + prog.done + '/' + prog.total + ' (' + prog.percent + '%)**');
    L.push('');
    (p.checklist || []).forEach(function (it) {
      L.push('- [' + (it.done ? 'x' : ' ') + '] ' + mdInline(it.text) + (it.markerId ? ' — marker ' + mdInline(it.markerId) : '') + (it.builtin ? '' : ' _(kustom)_'));
    });
    L.push('');

    L.push('## 6. Manifest Hash (SHA-256)');
    L.push('');
    L.push('Hanya metadata yang dicatat. Isi file tidak pernah disimpan, diunggah, atau disertakan.');
    L.push('');
    const hs = p.hashes || [];
    if (hs.length === 0) {
      L.push('_Tidak ada file yang di-hash._');
    } else {
      L.push('| Nama file | Ukuran | Tipe | Terakhir diubah (UTC) | SHA-256 |');
      L.push('| --- | --- | --- | --- | --- |');
      hs.forEach(function (h) {
        L.push('| ' + mdCell(h.name) + ' | ' + formatBytes(h.size) + ' (' + (Number(h.size) || 0) + ' B) | ' + mdCell(h.type) + ' | ' + isoOrDash(h.lastModified) + ' | `' + String(h.sha256).replace(/[^a-f0-9]/g, '') + '` |');
      });
      L.push('');
      L.push('```text');
      hs.forEach(function (h) { L.push(String(h.sha256).replace(/[^a-f0-9]/g, '') + '  ' + String(h.name).replace(/[\r\n]/g, ' ')); });
      L.push('```');
    }
    L.push('');
    L.push('---');
    L.push('_Gerbang ekspor lulus: semua marker sudah diredaksi, checklist lengkap, dan tidak ada pola rahasia terdeteksi._');
    L.push('');
    return L.join('\n');
  }

  function bundleFilename(pack, nowIso) {
    const title = ((pack && pack.report && pack.report.title) || 'evidence-pack').toLowerCase();
    const slug = title.replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 50) || 'evidence-pack';
    const date = String(nowIso || new Date().toISOString()).slice(0, 10);
    return slug + '-' + date + '.md';
  }

  /* ------------------------------------------------------------------ */
  /* Pack (de)serialisation & sanitising                                 */
  /* ------------------------------------------------------------------ */

  function str(v, max) { return typeof v === 'string' ? v.slice(0, max || LIMITS.long) : ''; }

  /**
   * Sanitise arbitrary input into a pack containing ONLY known fields.
   * Any unknown property (e.g. "content", "data") is dropped.
   * Returns {pack, warnings}.
   */
  function sanitizePack(input) {
    const warnings = [];
    if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('JSON bukan objek pack yang valid.');
    if (input.schema && input.schema !== SCHEMA) warnings.push('Skema "' + input.schema + '" berbeda dari ' + SCHEMA + '; dicoba tetap diimpor.');
    const r = input.report && typeof input.report === 'object' ? input.report : {};
    const pack = {
      schema: SCHEMA,
      report: {
        title: str(r.title, LIMITS.short),
        program: str(r.program, LIMITS.short),
        researcher: str(r.researcher, LIMITS.short),
        severity: SEVERITIES.indexOf(r.severity) !== -1 ? r.severity : 'medium',
        summary: str(r.summary),
        impact: str(r.impact),
        notes: str(r.notes)
      },
      timeline: [],
      markers: [],
      checklist: [],
      hashes: []
    };
    const seenMarker = new Set();
    (Array.isArray(input.markers) ? input.markers : []).forEach(function (m, i) {
      if (!m || typeof m !== 'object') return;
      const id = normalizeMarkerId(m.id);
      if (!MARKER_ID_RE.test(id)) { warnings.push('Marker #' + (i + 1) + ' dilewati: ID tidak valid.'); return; }
      if (seenMarker.has(id)) { warnings.push('Marker ' + id + ' ganda dilewati.'); return; }
      seenMarker.add(id);
      pack.markers.push({
        id: id,
        label: str(m.label, LIMITS.short) || id,
        type: MARKER_TYPES.indexOf(m.type) !== -1 ? m.type : 'other',
        location: str(m.location),
        status: REDACTION_STATUSES.indexOf(m.status) !== -1 ? m.status : 'pending'
      });
    });
    (Array.isArray(input.timeline) ? input.timeline : []).forEach(function (e, i) {
      if (!e || typeof e !== 'object') return;
      const t = normalizeTime(e.time);
      if (!t) { warnings.push('Event #' + (i + 1) + ' dilewati: waktu tidak valid.'); return; }
      pack.timeline.push({
        id: str(e.id, 64) || uid('ev'),
        time: t,
        title: str(e.title, LIMITS.short) || '(tanpa judul)',
        description: str(e.description),
        source: str(e.source, LIMITS.short),
        markerRefs: (Array.isArray(e.markerRefs) ? e.markerRefs : []).map(normalizeMarkerId).filter(function (x) { return MARKER_ID_RE.test(x); }),
        order: typeof e.order === 'number' && isFinite(e.order) ? e.order : i
      });
    });
    (Array.isArray(input.checklist) ? input.checklist : []).forEach(function (c) {
      if (!c || typeof c !== 'object' || !str(c.text).trim()) return;
      const mid = normalizeMarkerId(c.markerId);
      pack.checklist.push({
        id: str(c.id, 64) || uid('ck'),
        text: str(c.text, LIMITS.short),
        done: c.done === true,
        markerId: MARKER_ID_RE.test(mid) ? mid : '',
        builtin: c.builtin === true
      });
    });
    (Array.isArray(input.hashes) ? input.hashes : []).forEach(function (h, i) {
      if (!h || typeof h !== 'object') return;
      const sha = String(h.sha256 || '').toLowerCase();
      if (!SHA256_RE.test(sha)) { warnings.push('Hash #' + (i + 1) + ' dilewati: SHA-256 tidak valid.'); return; }
      pack.hashes.push({
        id: str(h.id, 64) || uid('h'),
        name: str(h.name, LIMITS.short) || 'tanpa-nama',
        size: Math.max(0, Number(h.size) || 0),
        type: str(h.type, 100),
        lastModified: Math.max(0, Number(h.lastModified) || 0),
        sha256: sha
      });
    });
    return { pack: pack, warnings: warnings };
  }

  function serializePack(pack) {
    const clean = sanitizePack(pack).pack;
    return JSON.stringify(clean, null, 2);
  }

  /* ------------------------------------------------------------------ */
  /* Seed data (synthetic only)                                          */
  /* ------------------------------------------------------------------ */

  let uidCounter = 0;
  function uid(prefix) {
    uidCounter += 1;
    return (prefix || 'id') + '-' + Date.now().toString(36) + '-' + uidCounter.toString(36);
  }

  function defaultChecklist() {
    return [
      { id: 'ck-builtin-1', text: 'Semua kredensial, cookie, dan header otorisasi dihapus dari bukti', done: false, markerId: '', builtin: true },
      { id: 'ck-builtin-2', text: 'Data pribadi (nama, email, telepon) pihak ketiga disamarkan', done: false, markerId: '', builtin: true },
      { id: 'ck-builtin-3', text: 'Hostname, IP internal, dan ID akun diganti placeholder', done: false, markerId: '', builtin: true },
      { id: 'ck-builtin-4', text: 'Screenshot diperiksa: tidak ada info sensitif tersisa', done: false, markerId: '', builtin: true },
      { id: 'ck-builtin-5', text: 'Hash file bukti dicatat dan diverifikasi', done: false, markerId: '', builtin: true },
      { id: 'ck-builtin-6', text: 'Laporan dibaca ulang sesuai kebijakan program', done: false, markerId: '', builtin: true }
    ];
  }

  /** Safe synthetic demo state that passes the export gate. */
  function seedPack() {
    const checklist = defaultChecklist().map(function (c) { return Object.assign({}, c, { done: true }); });
    checklist[0].markerId = 'MK-003';
    checklist[3].markerId = 'MK-004';
    checklist.push({ id: 'ck-custom-1', text: 'Nomor pesanan contoh diganti ORDER-XXXX', done: true, markerId: 'MK-002', builtin: false });
    return {
      schema: SCHEMA,
      report: {
        title: 'IDOR pada endpoint pesanan (contoh sintetis)',
        program: 'Program Contoh Sintetis (example.invalid)',
        researcher: 'peneliti-sintetis',
        severity: 'high',
        summary: 'Contoh sintetis: endpoint /api/orders/{id} di app.example.invalid mengembalikan pesanan milik akun lain ketika ID diganti. Semua nilai di laporan ini rekaan.',
        impact: 'Pada skenario rekaan, penyerang terautentikasi dapat membaca detail pesanan pengguna lain (nama produk, status pengiriman). Tidak ada data asli yang terlibat.',
        notes: 'Bukti dikumpulkan di lab lokal dengan akun uji A dan B yang fiktif.'
      },
      markers: [
        { id: 'MK-001', label: 'Endpoint pesanan', type: 'endpoint', location: 'Request baris 1: GET /api/orders/[ORDER-ID]', status: 'redacted' },
        { id: 'MK-002', label: 'ID pesanan korban', type: 'identifier', location: 'Path parameter, diganti ORDER-XXXX', status: 'redacted' },
        { id: 'MK-003', label: 'Header sesi akun uji', type: 'header', location: 'Request header sesi, nilai dihapus total', status: 'redacted' },
        { id: 'MK-004', label: 'Screenshot respons', type: 'screenshot', location: 'shot-02.png, area email diburamkan', status: 'redacted' },
        { id: 'MK-005', label: 'Email akun B', type: 'response', location: 'Body respons field "email", diganti user-b@example.invalid', status: 'redacted' }
      ],
      timeline: [
        { id: 'ev-seed-1', time: '2024-05-01T09:00:00', title: 'Lab lokal disiapkan', description: 'Dua akun uji fiktif (A dan B) dibuat di lingkungan lab sintetis.', source: 'Catatan lab', markerRefs: [], order: 0 },
        { id: 'ev-seed-2', time: '2024-05-01T09:20:00', title: 'Pesanan dibuat oleh akun B', description: 'Akun B membuat satu pesanan contoh. ID pesanan dicatat sebagai MK-002.', source: 'Proxy log (sintetis)', markerRefs: ['MK-002'], order: 1 },
        { id: 'ev-seed-3', time: '2024-05-01T09:45:00', title: 'Akun A meminta pesanan milik B', description: 'Akun A mengirim GET ke endpoint pesanan dengan ID milik B. Header sesi sudah diredaksi.', source: 'Proxy log (sintetis)', markerRefs: ['MK-001', 'MK-002', 'MK-003'], order: 2 },
        { id: 'ev-seed-4', time: '2024-05-01T09:46:00', title: 'Respons memuat data akun B', description: 'Server merespons 200 dengan detail pesanan B. Email diganti placeholder.', source: 'Screenshot shot-02.png', markerRefs: ['MK-004', 'MK-005'], order: 3 },
        { id: 'ev-seed-5', time: '2024-05-01T10:10:00', title: 'Bukti di-hash', description: 'File bukti sintetis di-hash SHA-256 secara lokal di browser.', source: 'evidence-pack-builder', markerRefs: [], order: 4 }
      ],
      checklist: checklist,
      hashes: [
        { id: 'h-seed-1', name: 'contoh-request.txt', size: 3, type: 'text/plain', lastModified: Date.UTC(2024, 4, 1, 9, 50), sha256: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' },
        { id: 'h-seed-2', name: 'kosong.log', size: 0, type: 'text/plain', lastModified: Date.UTC(2024, 4, 1, 9, 55), sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' }
      ]
    };
  }

  /**
   * Synthetic state that is deliberately BLOCKED: one pending marker, one
   * unredacted marker, incomplete checklist and a FAKE secret-like string.
   * The "secret" is an obviously fake placeholder, never a real credential.
   */
  function blockedDemoPack() {
    const p = seedPack();
    p.report.title = 'Contoh terblokir (sintetis)';
    p.markers[2].status = 'pending';
    p.markers[4].status = 'unredacted';
    p.checklist[1].done = false;
    p.checklist[3].done = false;
    p.timeline[2].description = 'Header belum dibersihkan: password=CONTOH-PALSU-bukan-rahasia (sintetis).';
    return p;
  }

  function emptyPack() {
    return {
      schema: SCHEMA,
      report: { title: '', program: '', researcher: '', severity: 'medium', summary: '', impact: '', notes: '' },
      timeline: [], markers: [], checklist: defaultChecklist(), hashes: []
    };
  }

  return {
    SCHEMA: SCHEMA,
    MARKER_ID_RE: MARKER_ID_RE,
    REDACTION_STATUSES: REDACTION_STATUSES,
    MARKER_TYPES: MARKER_TYPES,
    SEVERITIES: SEVERITIES,
    SECRET_RULES: SECRET_RULES,
    scanText: scanText,
    scanPack: scanPack,
    validateMarker: validateMarker,
    findDuplicateMarkerIds: findDuplicateMarkerIds,
    normalizeMarkerId: normalizeMarkerId,
    nextMarkerId: nextMarkerId,
    filterMarkers: filterMarkers,
    normalizeTime: normalizeTime,
    validateEvent: validateEvent,
    sortTimeline: sortTimeline,
    manualTimeline: manualTimeline,
    moveEvent: moveEvent,
    checklistProgress: checklistProgress,
    sha256Hex: sha256Hex,
    hashFileMetadata: hashFileMetadata,
    bufferToHex: bufferToHex,
    evaluateExportGate: evaluateExportGate,
    evaluateJsonExportGate: evaluateJsonExportGate,
    buildMarkdownBundle: buildMarkdownBundle,
    bundleFilename: bundleFilename,
    statusLabel: statusLabel,
    formatBytes: formatBytes,
    sanitizePack: sanitizePack,
    serializePack: serializePack,
    seedPack: seedPack,
    blockedDemoPack: blockedDemoPack,
    emptyPack: emptyPack,
    defaultChecklist: defaultChecklist,
    uid: uid
  };
});
