/*
 * evidence-pack-builder — UI layer. Vanilla JS, no network APIs, no innerHTML
 * with user data (all text goes through textContent).
 */
(function () {
  'use strict';

  const C = window.EPBCore;
  const STORAGE_KEY = 'evidence-pack-builder.state.v1';
  const MAX_HASH_BYTES = 512 * 1024 * 1024; // 512 MiB, keeps memory use sane

  /* ------------------------------------------------------------ state */

  let state = load();
  let tlMode = 'sorted';

  function load() {
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (raw) return C.sanitizePack(JSON.parse(raw)).pack;
    } catch (e) {
      console.warn('State lokal tidak valid, memuat seed sintetis.', e);
    }
    return C.seedPack();
  }

  function persist() {
    try {
      // sanitizePack guarantees only known metadata fields are written.
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(C.sanitizePack(state).pack));
    } catch (e) {
      toast('Gagal menyimpan ke localStorage: ' + e.message);
    }
  }

  function commit() {
    persist();
    renderAll();
  }

  /* ------------------------------------------------------------ dom helpers */

  const $ = function (sel, root) { return (root || document).querySelector(sel); };
  const $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

  function h(tag, attrs, children) {
    const el = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        const v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = v;
        else if (k.slice(0, 2) === 'on') el.addEventListener(k.slice(2), v);
        else if (v === true) el.setAttribute(k, '');
        else el.setAttribute(k, String(v));
      });
    }
    (children || []).forEach(function (c) {
      if (c === null || c === undefined || c === false) return;
      el.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    });
    return el;
  }

  function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }

  function showErrors(box, errors) {
    clear(box);
    if (!errors.length) { box.hidden = true; return; }
    box.hidden = false;
    box.appendChild(h('ul', null, errors.map(function (e) { return h('li', { text: e }); })));
  }

  let toastTimer = null;
  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.hidden = true; }, 3200);
  }

  function setStatus(el, msg, kind) {
    el.textContent = msg;
    el.className = 'status-line' + (kind ? ' ' + kind : '');
  }

  /** Reject secret-like input at entry (defence in depth; export gate re-checks). */
  function secretErrors(fields) {
    const errs = [];
    Object.keys(fields).forEach(function (label) {
      C.scanText(fields[label]).forEach(function (hit) {
        errs.push(label + ': terdeteksi pola rahasia (' + hit.label + '). Hapus nilai tersebut; aplikasi ini tidak menerima kredensial atau rahasia.');
      });
    });
    return errs;
  }

  function download(filename, text, mime) {
    const blob = new Blob([text], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = h('a', { href: url, download: filename });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (e) { /* fall through */ }
    const ta = h('textarea', { readonly: true, class: 'offscreen' });
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    ta.remove();
    return ok;
  }

  function fmtTime(t) {
    const n = C.normalizeTime(t);
    return n ? n.replace('T', ' ') : t;
  }

  function fmtDate(ms) {
    if (!ms) return '—';
    const d = new Date(ms);
    return isNaN(d) ? '—' : d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  }

  /* ------------------------------------------------------------ tabs */

  function initTabs() {
    const tabs = $$('[role="tab"]');
    function select(tab, focus) {
      tabs.forEach(function (t) {
        const on = t === tab;
        t.setAttribute('aria-selected', on ? 'true' : 'false');
        t.tabIndex = on ? 0 : -1;
        $('#' + t.getAttribute('aria-controls')).hidden = !on;
      });
      if (focus) tab.focus();
      if (tab.id === 'tab-export') renderExport();
      try { history.replaceState(null, '', '#' + tab.id.replace('tab-', '')); } catch (e) { /* file:// may refuse */ }
    }
    tabs.forEach(function (tab, i) {
      tab.addEventListener('click', function () { select(tab, false); });
      tab.addEventListener('keydown', function (e) {
        let idx = null;
        if (e.key === 'ArrowRight') idx = (i + 1) % tabs.length;
        else if (e.key === 'ArrowLeft') idx = (i - 1 + tabs.length) % tabs.length;
        else if (e.key === 'Home') idx = 0;
        else if (e.key === 'End') idx = tabs.length - 1;
        if (idx !== null) { e.preventDefault(); select(tabs[idx], true); }
      });
    });
    const hash = (location.hash || '').replace('#', '');
    const initial = hash && $('#tab-' + hash);
    if (initial) select(initial, false);
    window.EPBSelectTab = function (name) { const t = $('#tab-' + name); if (t) select(t, true); };
  }

  /* ------------------------------------------------------------ report */

  function initReport() {
    const form = $('#report-form');
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      const fd = new FormData(form);
      const data = {};
      ['title', 'program', 'researcher', 'severity', 'summary', 'impact', 'notes'].forEach(function (k) { data[k] = String(fd.get(k) || ''); });
      const errors = [];
      if (!data.title.trim()) errors.push('Judul laporan wajib diisi.');
      errors.push.apply(errors, secretErrors({ Judul: data.title, Program: data.program, Alias: data.researcher, Ringkasan: data.summary, Dampak: data.impact, Catatan: data.notes }));
      showErrors($('#report-errors'), errors);
      if (errors.length) { form.elements.title.focus(); return; }
      state.report = Object.assign({}, state.report, data);
      commit();
      $('#report-saved').textContent = 'Tersimpan ' + new Date().toLocaleTimeString();
    });
  }

  function renderReport() {
    const form = $('#report-form');
    const r = state.report;
    ['title', 'program', 'researcher', 'severity', 'summary', 'impact', 'notes'].forEach(function (k) {
      const el = form.elements[k];
      if (document.activeElement !== el) el.value = r[k] || (k === 'severity' ? 'medium' : '');
    });
  }

  /* ------------------------------------------------------------ timeline */

  function initTimeline() {
    const form = $('#event-form');
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      const id = form.elements.id.value;
      const ev = {
        time: form.elements.time.value,
        title: form.elements.title.value.trim(),
        description: form.elements.description.value,
        source: form.elements.source.value.trim(),
        markerRefs: $$('input[name="markerRef"]:checked', form).map(function (i) { return i.value; })
      };
      const errors = C.validateEvent(ev).concat(secretErrors({ Judul: ev.title, Deskripsi: ev.description, Sumber: ev.source }));
      showErrors($('#event-errors'), errors);
      if (errors.length) { form.elements[ev.time ? 'title' : 'time'].focus(); return; }
      ev.time = C.normalizeTime(ev.time);
      if (id) {
        state.timeline = state.timeline.map(function (x) { return x.id === id ? Object.assign({}, x, ev) : x; });
        toast('Event diperbarui.');
      } else {
        const maxOrder = state.timeline.reduce(function (m, x) { return Math.max(m, x.order || 0); }, -1);
        state.timeline.push(Object.assign({ id: C.uid('ev'), order: maxOrder + 1 }, ev));
        toast('Event ditambahkan.');
      }
      resetEventForm();
      commit();
    });
    $('#event-cancel').addEventListener('click', resetEventForm);
    $$('input[name="tl-mode"]').forEach(function (r) {
      r.addEventListener('change', function () {
        tlMode = r.value;
        $('#tl-mode-hint').textContent = tlMode === 'sorted'
          ? 'Tampilan diurutkan menurut waktu. Bundel ekspor selalu memakai urutan waktu; urutan manual dipakai sebagai pemecah seri bila waktunya sama.'
          : 'Urutan manual: pakai tombol Naik/Turun untuk menyusun ulang. Bundel ekspor tetap diurutkan menurut waktu.';
        renderTimeline();
      });
    });
  }

  function resetEventForm() {
    const form = $('#event-form');
    form.reset();
    form.elements.id.value = '';
    $('#event-form-title').textContent = 'Tambah event';
    $('#event-submit').textContent = 'Tambah event';
    $('#event-cancel').hidden = true;
    showErrors($('#event-errors'), []);
    renderEventMarkerOptions([]);
  }

  function editEvent(ev) {
    const form = $('#event-form');
    form.elements.id.value = ev.id;
    form.elements.time.value = C.normalizeTime(ev.time) || '';
    form.elements.title.value = ev.title;
    form.elements.description.value = ev.description || '';
    form.elements.source.value = ev.source || '';
    renderEventMarkerOptions(ev.markerRefs || []);
    $('#event-form-title').textContent = 'Edit event';
    $('#event-submit').textContent = 'Simpan perubahan';
    $('#event-cancel').hidden = false;
    form.scrollIntoView({ behavior: 'smooth', block: 'start' });
    form.elements.time.focus();
  }

  function renderEventMarkerOptions(selected) {
    const box = $('#event-marker-options');
    const keep = selected || $$('input[name="markerRef"]:checked', box).map(function (i) { return i.value; });
    clear(box);
    if (!state.markers.length) {
      box.appendChild(h('p', { class: 'hint', text: 'Belum ada marker. Tambahkan di tab Marker.' }));
      return;
    }
    state.markers.forEach(function (m) {
      const id = 'mref-' + m.id;
      box.appendChild(h('label', { class: 'chip-option', for: id }, [
        h('input', { type: 'checkbox', name: 'markerRef', value: m.id, id: id, checked: keep.indexOf(m.id) !== -1 }),
        h('span', { text: m.id + ' · ' + m.label })
      ]));
    });
  }

  function renderTimeline() {
    const list = $('#timeline-list');
    clear(list);
    const events = tlMode === 'sorted' ? C.sortTimeline(state.timeline) : C.manualTimeline(state.timeline);
    $('#timeline-empty').hidden = events.length > 0;
    const known = new Set(state.markers.map(function (m) { return m.id; }));
    const statusById = new Map(state.markers.map(function (m) { return [m.id, m.status]; }));
    events.forEach(function (ev, i) {
      const refs = (ev.markerRefs || []).map(function (ref) {
        const ok = known.has(ref);
        return h('span', { class: 'tag ' + (ok ? 'status-' + statusById.get(ref) : 'status-missing'), title: ok ? C.statusLabel(statusById.get(ref)) : 'Marker tidak dikenal' }, [ref]);
      });
      const controls = [];
      if (tlMode === 'manual') {
        controls.push(h('button', { type: 'button', class: 'btn icon up', 'aria-label': 'Naikkan ' + ev.title, disabled: i === 0, onclick: function () {
          state.timeline = C.moveEvent(state.timeline, ev.id, -1); commit(); focusAfter('[data-ev="' + cssEscape(ev.id) + '"] .up');
        } }, ['Naik']));
        controls.push(h('button', { type: 'button', class: 'btn icon down', 'aria-label': 'Turunkan ' + ev.title, disabled: i === events.length - 1, onclick: function () {
          state.timeline = C.moveEvent(state.timeline, ev.id, 1); commit(); focusAfter('[data-ev="' + cssEscape(ev.id) + '"] .down');
        } }, ['Turun']));
      }
      controls.push(h('button', { type: 'button', class: 'btn small', onclick: function () { editEvent(ev); } }, ['Edit']));
      controls.push(h('button', { type: 'button', class: 'btn small danger', onclick: function () {
        if (!window.confirm('Hapus event "' + ev.title + '"?')) return;
        state.timeline = state.timeline.filter(function (x) { return x.id !== ev.id; });
        commit(); toast('Event dihapus.');
      } }, ['Hapus']));
      list.appendChild(h('li', { class: 'event', 'data-ev': ev.id }, [
        h('div', { class: 'event-time' }, [h('time', { datetime: C.normalizeTime(ev.time), text: fmtTime(ev.time) })]),
        h('div', { class: 'event-body' }, [
          h('h3', { text: ev.title }),
          ev.source ? h('p', { class: 'meta', text: 'Sumber: ' + ev.source }) : null,
          ev.description ? h('p', { class: 'desc', text: ev.description }) : null,
          refs.length ? h('div', { class: 'tags', 'aria-label': 'Marker terkait' }, refs) : null
        ]),
        h('div', { class: 'event-actions' }, controls)
      ]));
    });
  }

  function focusAfter(sel) {
    const el = $(sel);
    if (el && !el.disabled) el.focus();
  }

  /* ------------------------------------------------------------ markers */

  function initMarkers() {
    const form = $('#marker-form');
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      const originalId = form.elements.originalId.value || null;
      const mk = {
        id: C.normalizeMarkerId(form.elements.id.value),
        label: form.elements.label.value.trim(),
        type: form.elements.type.value,
        location: form.elements.location.value.trim(),
        status: form.elements.status.value
      };
      const errors = C.validateMarker(mk, state.markers, originalId).concat(secretErrors({ Label: mk.label, Lokasi: mk.location }));
      showErrors($('#marker-errors'), errors);
      if (errors.length) { form.elements.id.focus(); return; }
      if (originalId) {
        state.markers = state.markers.map(function (m) { return m.id === originalId ? mk : m; });
        if (originalId !== mk.id) renameMarkerRefs(originalId, mk.id);
        toast('Marker ' + mk.id + ' diperbarui.');
      } else {
        state.markers.push(mk);
        toast('Marker ' + mk.id + ' ditambahkan.');
      }
      resetMarkerForm();
      commit();
    });
    form.elements.id.addEventListener('input', function () {
      const errs = C.validateMarker({ id: form.elements.id.value, label: 'x', type: 'other', status: 'pending' }, state.markers, form.elements.originalId.value || null);
      form.elements.id.setAttribute('aria-invalid', errs.length ? 'true' : 'false');
    });
    $('#marker-cancel').addEventListener('click', resetMarkerForm);
    $('#marker-search').addEventListener('input', renderMarkers);
    $('#marker-filter').addEventListener('change', renderMarkers);
  }

  function renameMarkerRefs(from, to) {
    state.timeline.forEach(function (ev) { ev.markerRefs = (ev.markerRefs || []).map(function (r) { return r === from ? to : r; }); });
    state.checklist.forEach(function (c) { if (c.markerId === from) c.markerId = to; });
  }

  function resetMarkerForm() {
    const form = $('#marker-form');
    form.reset();
    form.elements.originalId.value = '';
    form.elements.id.value = C.nextMarkerId(state.markers);
    form.elements.id.removeAttribute('aria-invalid');
    $('#marker-form-title').textContent = 'Tambah marker';
    $('#marker-submit').textContent = 'Tambah marker';
    $('#marker-cancel').hidden = true;
    showErrors($('#marker-errors'), []);
  }

  function editMarker(m) {
    const form = $('#marker-form');
    form.elements.originalId.value = m.id;
    form.elements.id.value = m.id;
    form.elements.label.value = m.label;
    form.elements.type.value = m.type;
    form.elements.location.value = m.location || '';
    form.elements.status.value = m.status;
    $('#marker-form-title').textContent = 'Edit marker ' + m.id;
    $('#marker-submit').textContent = 'Simpan perubahan';
    $('#marker-cancel').hidden = false;
    form.scrollIntoView({ behavior: 'smooth', block: 'start' });
    form.elements.label.focus();
  }

  function refCount(id) {
    const t = state.timeline.filter(function (ev) { return (ev.markerRefs || []).indexOf(id) !== -1; }).length;
    const c = state.checklist.filter(function (it) { return it.markerId === id; }).length;
    return { timeline: t, checklist: c };
  }

  function renderMarkers() {
    const tbody = $('#marker-tbody');
    clear(tbody);
    const rows = C.filterMarkers(state.markers, $('#marker-search').value, $('#marker-filter').value)
      .slice().sort(function (a, b) { return a.id.localeCompare(b.id); });
    $('#marker-empty').hidden = state.markers.length > 0;
    $('#marker-noresult').hidden = !(state.markers.length > 0 && rows.length === 0);
    $('#marker-table').hidden = rows.length === 0;
    rows.forEach(function (m) {
      const rc = refCount(m.id);
      const statusSel = h('select', { 'aria-label': 'Status redaksi ' + m.id, class: 'inline-select status-' + m.status, onchange: function (e) {
        m.status = e.target.value; commit(); toast(m.id + ': ' + C.statusLabel(m.status));
      } }, C.REDACTION_STATUSES.map(function (s) { return h('option', { value: s, selected: s === m.status, text: C.statusLabel(s) }); }));
      tbody.appendChild(h('tr', null, [
        h('th', { scope: 'row' }, [h('code', { text: m.id })]),
        h('td', { text: m.label }),
        h('td', { text: m.type }),
        h('td', { class: 'wrap-cell', text: m.location || '—' }),
        h('td', null, [statusSel]),
        h('td', { text: rc.timeline + ' event, ' + rc.checklist + ' item' }),
        h('td', { class: 'row-actions' }, [
          h('button', { type: 'button', class: 'btn small', onclick: function () { editMarker(m); }, 'aria-label': 'Edit ' + m.id }, ['Edit']),
          h('button', { type: 'button', class: 'btn small danger', 'aria-label': 'Hapus ' + m.id, onclick: function () {
            const used = rc.timeline + rc.checklist;
            const msg = used ? 'Marker ' + m.id + ' dirujuk oleh ' + rc.timeline + ' event dan ' + rc.checklist + ' item checklist. Rujukan akan dihapus. Lanjutkan?' : 'Hapus marker ' + m.id + '?';
            if (!window.confirm(msg)) return;
            state.markers = state.markers.filter(function (x) { return x.id !== m.id; });
            state.timeline.forEach(function (ev) { ev.markerRefs = (ev.markerRefs || []).filter(function (r) { return r !== m.id; }); });
            state.checklist.forEach(function (c) { if (c.markerId === m.id) c.markerId = ''; });
            commit(); toast('Marker ' + m.id + ' dihapus.');
          } }, ['Hapus'])
        ])
      ]));
    });
  }

  /* ------------------------------------------------------------ checklist */

  function initChecklist() {
    const form = $('#check-form');
    form.addEventListener('submit', function (e) {
      e.preventDefault();
      const id = form.elements.id.value;
      const text = form.elements.text.value.trim();
      const markerId = form.elements.markerId.value;
      const errors = [];
      if (!text) errors.push('Teks item wajib diisi.');
      if (text.length > 200) errors.push('Teks maksimal 200 karakter.');
      if (state.checklist.some(function (c) { return c.id !== id && c.text.toLowerCase() === text.toLowerCase(); })) errors.push('Item dengan teks yang sama sudah ada.');
      errors.push.apply(errors, secretErrors({ Teks: text }));
      showErrors($('#check-errors'), errors);
      if (errors.length) { form.elements.text.focus(); return; }
      if (id) {
        state.checklist = state.checklist.map(function (c) { return c.id === id ? Object.assign({}, c, { text: c.builtin ? c.text : text, markerId: markerId }) : c; });
        toast('Item diperbarui.');
      } else {
        state.checklist.push({ id: C.uid('ck'), text: text, done: false, markerId: markerId, builtin: false });
        toast('Item ditambahkan.');
      }
      resetCheckForm();
      commit();
    });
    $('#check-cancel').addEventListener('click', resetCheckForm);
  }

  function resetCheckForm() {
    const form = $('#check-form');
    form.reset();
    form.elements.id.value = '';
    form.elements.text.readOnly = false;
    $('#check-form-title').textContent = 'Tambah item kustom';
    $('#check-submit').textContent = 'Tambah item';
    $('#check-cancel').hidden = true;
    showErrors($('#check-errors'), []);
  }

  function editCheck(c) {
    const form = $('#check-form');
    form.elements.id.value = c.id;
    form.elements.text.value = c.text;
    form.elements.text.readOnly = !!c.builtin;
    renderCheckMarkerSelect(c.markerId);
    $('#check-form-title').textContent = c.builtin ? 'Tautkan marker ke item bawaan' : 'Edit item kustom';
    $('#check-submit').textContent = 'Simpan perubahan';
    $('#check-cancel').hidden = false;
    form.scrollIntoView({ behavior: 'smooth', block: 'start' });
    (c.builtin ? form.elements.markerId : form.elements.text).focus();
  }

  function renderCheckMarkerSelect(value) {
    const sel = $('#check-marker-select');
    const cur = value !== undefined ? value : sel.value;
    clear(sel);
    sel.appendChild(h('option', { value: '', text: '— Tidak ada —' }));
    state.markers.forEach(function (m) { sel.appendChild(h('option', { value: m.id, text: m.id + ' · ' + m.label })); });
    sel.value = state.markers.some(function (m) { return m.id === cur; }) ? cur : '';
  }

  function renderChecklist() {
    const list = $('#checklist-list');
    clear(list);
    const prog = C.checklistProgress(state.checklist);
    $('#checklist-progress').value = prog.percent;
    $('#checklist-progress-label').textContent = prog.percent + '% (' + prog.done + '/' + prog.total + ')';
    const pill = $('#checklist-blockers');
    pill.textContent = prog.remaining ? prog.remaining + ' penghalang tersisa' : (prog.total ? 'Semua selesai' : 'Kosong');
    pill.className = 'pill ' + (prog.remaining || !prog.total ? 'bad' : 'good');
    $('#checklist-empty').hidden = state.checklist.length > 0;
    const byId = new Map(state.markers.map(function (m) { return [m.id, m]; }));
    state.checklist.forEach(function (c) {
      const cbId = 'ck-' + c.id;
      const mk = c.markerId ? byId.get(c.markerId) : null;
      list.appendChild(h('li', { class: 'check-item' + (c.done ? ' done' : ' blocker') }, [
        h('input', { type: 'checkbox', id: cbId, checked: c.done, onchange: function (e) { c.done = e.target.checked; commit(); focusAfter('#' + cssEscape(cbId)); } }),
        h('label', { for: cbId }, [
          h('span', { class: 'check-text', text: c.text }),
          h('span', { class: 'check-meta' }, [
            c.builtin ? h('span', { class: 'tag muted', text: 'bawaan' }) : h('span', { class: 'tag muted', text: 'kustom' }),
            c.markerId ? h('span', { class: 'tag ' + (mk ? 'status-' + mk.status : 'status-missing'), text: c.markerId + (mk ? ' · ' + C.statusLabel(mk.status) : ' · tidak dikenal') }) : null,
            c.done ? null : h('span', { class: 'tag status-unredacted', text: 'Penghalang' })
          ])
        ]),
        h('div', { class: 'row-actions' }, [
          h('button', { type: 'button', class: 'btn small', 'aria-label': 'Edit item ' + c.text, onclick: function () { editCheck(c); } }, ['Edit']),
          c.builtin ? null : h('button', { type: 'button', class: 'btn small danger', 'aria-label': 'Hapus item ' + c.text, onclick: function () {
            if (!window.confirm('Hapus item "' + c.text + '"?')) return;
            state.checklist = state.checklist.filter(function (x) { return x.id !== c.id; });
            commit(); toast('Item dihapus.');
          } }, ['Hapus'])
        ])
      ]));
    });
  }

  function cssEscape(s) { return (window.CSS && CSS.escape) ? CSS.escape(s) : s.replace(/[^a-zA-Z0-9_-]/g, '\\$&'); }

  /* ------------------------------------------------------------ hashing */

  function initHashing() {
    const input = $('#file-input');
    input.addEventListener('change', function () { hashFiles(input.files); input.value = ''; });
    const dz = $('#dropzone');
    ['dragenter', 'dragover'].forEach(function (t) { dz.addEventListener(t, function (e) { e.preventDefault(); dz.classList.add('over'); }); });
    ['dragleave', 'drop'].forEach(function (t) { dz.addEventListener(t, function (e) { e.preventDefault(); dz.classList.remove('over'); }); });
    dz.addEventListener('drop', function (e) { if (e.dataTransfer && e.dataTransfer.files) hashFiles(e.dataTransfer.files); });
    // Prevent the browser from opening dropped files elsewhere on the page.
    window.addEventListener('dragover', function (e) { e.preventDefault(); });
    window.addEventListener('drop', function (e) { e.preventDefault(); });
  }

  async function hashFiles(fileList) {
    const files = Array.prototype.slice.call(fileList || []);
    if (!files.length) return;
    const status = $('#hash-status');
    let done = 0;
    const failures = [];
    for (const f of files) {
      if (f.size > MAX_HASH_BYTES) { failures.push(f.name + ': lebih dari 512 MiB'); continue; }
      setStatus(status, 'Menghitung SHA-256 ' + (done + 1) + '/' + files.length + ': ' + f.name + '…');
      try {
        const meta = await C.hashFileMetadata(f);
        const nameHits = C.scanText(meta.name);
        if (nameHits.length) { failures.push(meta.name + ': nama file mengandung pola rahasia, tidak dicatat'); continue; }
        state.hashes.push(meta);
        done += 1;
      } catch (e) {
        failures.push(f.name + ': ' + e.message);
      }
    }
    commit();
    setStatus(status, done + ' file di-hash (hanya metadata yang disimpan).' + (failures.length ? ' Gagal: ' + failures.join('; ') : ''), failures.length ? 'bad' : 'good');
  }

  function renderHashes() {
    const tbody = $('#hash-tbody');
    clear(tbody);
    $('#hash-empty').hidden = state.hashes.length > 0;
    tbody.parentElement.hidden = state.hashes.length === 0;
    state.hashes.forEach(function (rec) {
      tbody.appendChild(h('tr', null, [
        h('th', { scope: 'row', class: 'wrap-cell', text: rec.name }),
        h('td', { text: C.formatBytes(rec.size) }),
        h('td', { text: rec.type || '—' }),
        h('td', { text: fmtDate(rec.lastModified) }),
        h('td', null, [h('code', { class: 'hash', text: rec.sha256 })]),
        h('td', { class: 'row-actions' }, [
          h('button', { type: 'button', class: 'btn small', 'aria-label': 'Salin hash ' + rec.name, onclick: async function () {
            toast((await copyText(rec.sha256)) ? 'Hash disalin.' : 'Gagal menyalin; pilih teks hash secara manual.');
          } }, ['Salin']),
          h('button', { type: 'button', class: 'btn small danger', 'aria-label': 'Hapus catatan hash ' + rec.name, onclick: function () {
            state.hashes = state.hashes.filter(function (x) { return x.id !== rec.id; });
            commit(); toast('Catatan hash dihapus.');
          } }, ['Hapus'])
        ])
      ]));
    });
  }

  /* ------------------------------------------------------------ export */

  function groupReasons(reasons) {
    const titles = { marker: 'Marker belum diredaksi', checklist: 'Checklist belum lengkap', secret: 'Kemungkinan rahasia terdeteksi', reference: 'Rujukan marker rusak' };
    const groups = {};
    reasons.forEach(function (r) { (groups[r.kind] = groups[r.kind] || []).push(r.message); });
    return Object.keys(groups).map(function (k) { return { title: titles[k] || k, items: groups[k] }; });
  }

  function renderGate(gate) {
    const box = $('#gate-box');
    clear(box);
    box.className = 'gate ' + (gate.ok ? 'ok' : 'blocked');
    if (gate.ok) {
      box.appendChild(h('p', { class: 'gate-title', text: 'LULUS: siap diekspor' }));
      box.appendChild(h('p', { text: 'Semua marker sudah diredaksi, checklist lengkap, dan tidak ada pola rahasia.' }));
    } else {
      box.appendChild(h('p', { class: 'gate-title', text: 'DIBLOKIR: ekspor ditahan (' + gate.reasons.length + ' alasan)' }));
      groupReasons(gate.reasons).forEach(function (g) {
        box.appendChild(h('h3', { text: g.title + ' (' + g.items.length + ')' }));
        box.appendChild(h('ul', null, g.items.map(function (m) { return h('li', { text: m }); })));
      });
    }
    $('#btn-export-md').disabled = !gate.ok;
    $('#btn-copy-md').disabled = !gate.ok;
  }

  function renderExport() {
    const gate = C.evaluateExportGate(state);
    renderGate(gate);
    const pre = $('#md-preview');
    if (gate.ok) {
      pre.textContent = C.buildMarkdownBundle(state);
      pre.classList.remove('blocked');
    } else {
      pre.textContent = 'Pratinjau tidak tersedia: ekspor diblokir.\n\nPerbaiki alasan di atas, atau muat "Reset ke seed sintetis" di tab Data untuk melihat contoh yang lolos.';
      pre.classList.add('blocked');
    }
  }

  function initExport() {
    $('#btn-refresh-preview').addEventListener('click', function () { renderExport(); toast('Pratinjau diperbarui.'); });
    $('#btn-export-md').addEventListener('click', function () {
      const gate = C.evaluateExportGate(state);
      if (!gate.ok) { renderGate(gate); setStatus($('#export-status'), 'Ekspor diblokir. Lihat alasan di atas.', 'bad'); return; }
      const now = new Date().toISOString();
      const md = C.buildMarkdownBundle(state, now);
      download(C.bundleFilename(state, now), md, 'text/markdown;charset=utf-8');
      setStatus($('#export-status'), 'Bundel diunduh: ' + C.bundleFilename(state, now), 'good');
    });
    $('#btn-copy-md').addEventListener('click', async function () {
      const gate = C.evaluateExportGate(state);
      if (!gate.ok) { renderGate(gate); return; }
      toast((await copyText(C.buildMarkdownBundle(state))) ? 'Markdown disalin.' : 'Gagal menyalin.');
    });
  }

  /* ------------------------------------------------------------ data */

  function initData() {
    $('#btn-seed').addEventListener('click', function () {
      if (!window.confirm('Ganti semua data dengan seed sintetis yang lolos gerbang ekspor?')) return;
      state = C.seedPack(); afterReplace(); setStatus($('#data-status'), 'Seed sintetis dimuat (lolos gerbang ekspor).', 'good');
    });
    $('#btn-blocked').addEventListener('click', function () {
      if (!window.confirm('Ganti semua data dengan demo terblokir (marker belum diredaksi, checklist belum lengkap, contoh pola rahasia palsu)?')) return;
      state = C.blockedDemoPack(); afterReplace(); setStatus($('#data-status'), 'Demo terblokir dimuat. Buka tab Ekspor untuk melihat alasannya.', 'bad');
    });
    $('#btn-empty').addEventListener('click', function () {
      if (!window.confirm('Kosongkan semua data? Checklist bawaan tetap ada.')) return;
      state = C.emptyPack(); afterReplace(); setStatus($('#data-status'), 'Data dikosongkan.', '');
    });
    $('#btn-export-json').addEventListener('click', function () {
      const gate = C.evaluateJsonExportGate(state);
      if (!gate.ok) {
        setStatus($('#data-status'), 'Ekspor JSON diblokir: ' + gate.reasons.map(function (r) { return r.message; }).join(' '), 'bad');
        return;
      }
      const now = new Date().toISOString();
      download(C.bundleFilename(state, now).replace(/\.md$/, '.json'), C.serializePack(state), 'application/json');
      setStatus($('#data-status'), 'Pack JSON diunduh.', 'good');
    });
    $('#import-input').addEventListener('change', async function (e) {
      const f = e.target.files && e.target.files[0];
      e.target.value = '';
      if (!f) return;
      if (f.size > 5 * 1024 * 1024) { setStatus($('#data-status'), 'File impor terlalu besar (maks 5 MiB).', 'bad'); return; }
      try {
        const parsed = JSON.parse(await f.text());
        const res = C.sanitizePack(parsed);
        const secrets = C.scanPack(res.pack);
        if (secrets.length) {
          setStatus($('#data-status'), 'Impor ditolak: ' + secrets.length + ' kemungkinan rahasia (' + secrets.map(function (s) { return s.path + ': ' + s.label; }).join('; ') + '). Bersihkan file lalu coba lagi.', 'bad');
          return;
        }
        if (!window.confirm('Impor akan mengganti data saat ini. Lanjutkan?')) return;
        state = res.pack; afterReplace();
        setStatus($('#data-status'), 'Impor berhasil.' + (res.warnings.length ? ' Peringatan: ' + res.warnings.join(' ') : ''), res.warnings.length ? '' : 'good');
      } catch (err) {
        setStatus($('#data-status'), 'Impor gagal: ' + err.message, 'bad');
      }
    });
  }

  function afterReplace() {
    resetEventForm(); resetMarkerForm(); resetCheckForm();
    commit();
  }

  /* ------------------------------------------------------------ sidebar */

  function renderSummary() {
    const gate = C.evaluateExportGate(state);
    const redacted = state.markers.filter(function (m) { return m.status === 'redacted'; }).length;
    const prog = C.checklistProgress(state.checklist);
    $('#stat-events').textContent = state.timeline.length;
    $('#stat-markers').textContent = redacted + '/' + state.markers.length;
    $('#stat-checklist').textContent = prog.percent + '%';
    $('#stat-hashes').textContent = state.hashes.length;
    $('#count-timeline').textContent = state.timeline.length;
    $('#count-markers').textContent = state.markers.length;
    $('#count-checklist').textContent = prog.percent + '%';
    $('#count-hashes').textContent = state.hashes.length;
    const pill = $('#gate-pill');
    pill.textContent = gate.ok ? 'Gerbang ekspor: LULUS' : 'Gerbang ekspor: DIBLOKIR (' + gate.reasons.length + ')';
    pill.className = 'pill ' + (gate.ok ? 'good' : 'bad');
    const ul = $('#side-blockers');
    clear(ul);
    if (gate.ok) {
      ul.appendChild(h('li', { class: 'none', text: 'Tidak ada. Bundel siap diekspor.' }));
    } else {
      groupReasons(gate.reasons).forEach(function (g) {
        ul.appendChild(h('li', null, [h('strong', { text: g.items.length + '× ' }), g.title]));
      });
      ul.appendChild(h('li', { class: 'link-row' }, [h('button', { type: 'button', class: 'btn small', onclick: function () { window.EPBSelectTab('export'); } }, ['Lihat detail'])]));
    }
  }

  function renderAll() {
    renderReport();
    renderEventMarkerOptions();
    renderTimeline();
    renderMarkers();
    renderCheckMarkerSelect();
    renderChecklist();
    renderHashes();
    renderSummary();
    if (!$('#panel-export').hidden) renderExport();
  }

  /* ------------------------------------------------------------ boot */

  initTabs();
  initReport();
  initTimeline();
  initMarkers();
  initChecklist();
  initHashing();
  initExport();
  initData();
  resetMarkerForm();
  renderAll();
  persist();
})();
