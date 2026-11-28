/* OriginTrace graphical front end - the page.
 *
 * The page shows what the local server (gui/server.py) reads from the evidence image and from the reports
 * of the command-line tool. It makes no finding of its own.
 *
 * One rule holds everywhere in this file: a value that comes from the evidence (a file name, a URL, a
 * command line, the text of a report) is put into the page as TEXT - with textContent or a text node -
 * and never as markup. There is no innerHTML in this file, and no link is built from such a value.
 */
'use strict';
(function () {
  // ------------------------------------------------------------------------------------------ state
  const S = {
    app: null,              // what /api/state returned last
    volume: null,           // byte offset of the volume whose folder is shown
    folder: null,           // record number of the folder shown
    unreadable: 0,          // entries of that folder that could not be read (listed as a count, never left out silently)
    unreadableReasons: [],  // the first reasons for them
    folderSequence: null,   // and its sequence number (null for the root folder)
    path: [],               // names from the root of the volume to the folder shown
    entries: [], cut: false,
    filter: '', sort: { key: 'name', dir: 1 },
    selected: null,         // the entry selected in the listing (with volume and path)
    selectToken: 0,         // counts the selections: an answer that comes back for an earlier one is dropped
    entryInfo: null,        // its metadata (/api/fs/entry)
    tab: 'overview',
    runId: null,            // the run whose result is shown
    reports: {},            // run id -> JSON report
    candidate: {},          // run id -> index of the candidate shown
    consoleLines: {},       // run id -> lines received so far
    consolePos: {},         // run id -> position in the console output up to which lines were received
    consoleDone: {},        // run id -> true once the server said that no more lines will come
    tree: {},               // "offset:record-sequence" -> {expanded, loaded, folders}
    known: {},              // "offset|path" -> {record, sequence} of a folder that was seen
    consoleAsked: {},       // run id -> true once its console output was fetched
    viewer: { offset: 0, stream: null, key: null },
    focus: null,            // a selector of what to bring into view once the tab is drawn (a source record, 3.7)
    batch: {},              // run id -> batch.json of a batch run (3.7), or {problem}
    batchItem: {},          // run id -> place in the batch of the file whose result is shown (none: the list of files)
    timer: null, busy: false
  };
  const PAGE_HEX = 4096, PAGE_TEXT = 65536, MAX_ROWS = 3000;
  const TABS = [
    ['Case', [['overview', 'Evidence overview']]],
    ['Selected file', [['meta', 'File metadata'], ['hex', 'Hex'], ['text', 'Text']]],
    ['Result', [['origin', 'Origin'], ['timeline', 'Timeline'], ['sources', 'Sources'], ['report', 'Report'], ['log', 'Run log']]]
  ];

  // ------------------------------------------------------------------------------------------ small helpers
  const $ = (id) => document.getElementById(id);

  /* Build an element. props: class, text, title, type, value, placeholder, disabled, hidden, colSpan, htmlFor, id,
     checked, rows, on<event>. Children are nodes or strings (strings become text nodes). */
  function h(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === undefined || value === null || value === false) continue;
      if (key === 'class') node.className = value;
      else if (key === 'text') node.textContent = String(value);
      else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
      else if (key === 'dataset') Object.assign(node.dataset, value);
      else if (key in node) node[key] = value;
      else node.setAttribute(key, value);
    }
    for (const child of children.flat(Infinity)) {
      if (child === undefined || child === null || child === false) continue;
      node.appendChild(typeof child === 'object' ? child : document.createTextNode(String(child)));
    }
    return node;
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }
  function fill(node, ...children) { clear(node); node.append(...children.flat(Infinity).filter((c) => c !== undefined && c !== null && c !== false)); return node; }

  async function api(path, body) {
    const options = { credentials: 'same-origin', headers: {} };
    if (body !== undefined) {
      options.method = 'POST';
      options.headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(body);
    }
    const response = await fetch(path, options);
    let value = null;
    try { value = await response.json(); } catch (error) { value = null; }
    if (!response.ok) throw new Error((value && value.error) || ('The request failed (' + response.status + ')'));
    return value;
  }

  function size(bytes) {
    if (bytes === null || bytes === undefined) return '';
    if (bytes < 1024) return bytes + ' B';
    const units = ['KiB', 'MiB', 'GiB', 'TiB'];
    let value = bytes / 1024, unit = 0;
    while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1; }
    return value.toFixed(value < 10 ? 2 : 1) + ' ' + units[unit];
  }
  /* A time of the listing without its 'UTC' (the column heading says it). */
  function plainTime(text) { return String(text || '').replace(' UTC', ''); }
  function exact(bytes) { return bytes === null || bytes === undefined ? '' : bytes.toLocaleString('en-US') + ' bytes'; }
  function labelClass(label) {
    const text = String(label || '').toLowerCase();
    if (text.startsWith('corroborated')) return 'corroborated';
    if (text.startsWith('directly')) return 'directly';
    if (text.startsWith('inferred')) return 'inferred';
    if (text.startsWith('indeterminate')) return 'indeterminate';
    return 'plain';
  }
  function chip(text, kind) { return h('span', { class: 'chip ' + (kind || labelClass(text)), text: text }); }
  function facts(pairs) {
    const list = h('dl', { class: 'facts' });
    for (const [name, value] of pairs) {
      if (value === undefined || value === null || value === '' || (Array.isArray(value) && !value.length)) continue;
      list.append(h('dt', { text: name }), h('dd', null, Array.isArray(value) ? value.join('; ') : (typeof value === 'object' && value.nodeType ? value : String(value))));
    }
    return list;
  }
  function bullet(items, empty) {
    if (!items || !items.length) return empty ? h('p', { class: 'small', text: empty }) : null;
    return h('ul', { class: 'plain' }, items.map((item) => h('li', null, typeof item === 'object' && item.nodeType ? item : String(item))));
  }
  function table(headers, rows, classes) {
    return h('table', { class: 'data' },
      h('thead', null, h('tr', null, headers.map((text) => h('th', { text: text })))),
      h('tbody', null, rows.map((cells) => h('tr', null, cells.map((cell, index) =>
        h('td', { class: (classes && classes[index]) || null }, cell === null || cell === undefined ? '' : (typeof cell === 'object' && cell.nodeType ? cell : String(cell))))))));
  }
  function theCase() { return S.app && S.app.case; }
  function volumeInfo(offset) { return ((theCase() || {}).volumes || []).find((v) => v.offset === offset) || null; }
  function volumeName(volume) {
    if (!volume) return '';
    const letter = volume.drive_letter ? volume.drive_letter + ':' : 'no drive letter established';
    return letter + ' - ' + volume.label + ' (' + volume.filesystem + ', at byte ' + volume.offset + ')';
  }
  /* The path of an entry the way Windows writes it; with the drive letter when the case knows it. */
  function windowsPath(offset, names) {
    const volume = volumeInfo(offset);
    return (volume && volume.drive_letter ? volume.drive_letter + ':' : '') + '\\' + names.join('\\');
  }
  function runById(id) { return ((theCase() || {}).runs || []).find((run) => run.id === id) || null; }
  function active(run) { return run && (run.state === 'queued' || run.state === 'running'); }
  /* The file a row of the listing names, as the tool's reports name it: its MFT record AND the sequence number of
     that file ("record-sequence"). null when the row has none: a deleted name whose record has been given to another
     file since, or a record that could not be read. Nothing is asked about a row, matched with it or traced for it by
     its record number alone - NTFS gives a freed record to the next file that needs one. */
  function referenceOf(entry) {
    if (!entry || entry.record_reused || entry.sequence === null || entry.sequence === undefined) return null;
    return entry.record + '-' + entry.sequence;
  }
  /* The run of this case that traced the file of a row: the latest trace of exactly that record-sequence on the row's
     volume that has a result or is under way. A run with a record number alone (made before 3.5 for a deleted file:
     "whatever the record holds") and a run the case cannot tie to its image are never taken for it. */
  function runOf(entry) {
    const reference = referenceOf(entry);
    const runs = reference === null ? [] : ((theCase() || {}).runs || []).filter((run) => run.kind === 'trace' && run.volume === entry.volume
      && run.record === reference && !run.image_unverified && (run.state === 'finished' || active(run)));
    return runs.length ? runs[runs.length - 1] : null;
  }
  /* Why nothing is shown or traced for a row that names no record-sequence (referenceOf). */
  function unidentified(entry) {
    return entry.record_reused
      ? 'This deleted name points at MFT record ' + entry.record + ', which has been given to another file since (the sequence number of the record has moved on). What the record holds now is that file\'s, not this one\'s: its metadata and content are not shown for this name, and the record is not traced for it. “Trace by name…” lists every record that still bears this name.'
      : 'The MFT record of this name (' + entry.record + ') could not be read, so it is not known whether it still holds this file: nothing of it is shown for this name, and it is not traced. “Trace by name…” lists every record that bears this name.';
  }
  /* A row as the key of the view that shows it (the scroll position is kept while the same row is shown). */
  function rowKey(entry) { return entry ? [entry.volume, entry.record, entry.sequence, entry.name].join('/') : ''; }
  function setStatus(text, busy) {
    fill($('status-left'), busy ? h('span', { class: 'spinner' }) : null, busy ? ' ' : null, h('span', { class: busy ? 'busy' : null, text: text || '' }));
  }
  function fail(error) { messageDialog('That did not work', String(error && error.message ? error.message : error)); }

  // ------------------------------------------------------------------------------------------ dialogs
  function openDialog(title, body, buttons, narrow) {
    const layer = $('dialog-layer');
    const dialog = h('div', { class: 'dialog' + (narrow ? ' narrow' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
      h('header', { text: title }), h('div', { class: 'body' }, body), h('footer', null, buttons));
    fill(layer, dialog);
    layer.hidden = false;
    const first = dialog.querySelector('input, textarea, select, button');
    if (first) first.focus();
    return dialog;
  }
  function closeDialog() { $('dialog-layer').hidden = true; clear($('dialog-layer')); }
  function messageDialog(title, text) {
    openDialog(title, h('p', { text: text }), [h('button', { class: 'primary', type: 'button', text: 'Close', onclick: closeDialog })], true);
  }

  /* A dialog that lists the folders of this machine, to pick a file or a folder. */
  async function pickPath(mode, start, done) {
    let current = null, chosen = null;
    const pathBox = h('input', { type: 'text', value: start || '', 'aria-label': 'Folder shown' });
    const list = h('div', { class: 'picker' });
    const error = h('p', { class: 'error' });
    const places = h('div', { class: 'places' });
    const choose = h('button', { class: 'primary', type: 'button', text: mode === 'folder' ? 'Use this folder' : 'Choose', disabled: mode !== 'folder' });
    async function show(path) {
      try {
        current = await api('/api/host?path=' + encodeURIComponent(path || ''));
      } catch (problem) { error.textContent = problem.message; return; }
      chosen = null;
      choose.disabled = mode !== 'folder';
      pathBox.value = current.path;
      error.textContent = current.error ? 'This folder cannot be read: ' + current.error : '';
      const rows = [];
      if (current.parent) rows.push(h('div', { class: 'item', ondblclick: () => show(current.parent) }, h('span', { text: '\u2191' }), h('span', { class: 'name', text: '.. (up)' })));
      for (const entry of current.entries) {
        if (mode === 'folder' && entry.kind !== 'folder') continue;
        const row = h('div', { class: 'item' + (entry.image ? ' image' : '') },
          h('span', { text: entry.kind === 'folder' ? '\uD83D\uDCC1' : '\uD83D\uDCC4' }), h('span', { class: 'name', text: entry.name }),
          h('span', { class: 'small', text: entry.kind === 'folder' ? '' : size(entry.size) }), h('span', { class: 'small', text: entry.modified || '' }));
        if (entry.kind === 'folder') row.addEventListener('dblclick', () => show(entry.path));
        row.addEventListener('click', () => {
          for (const other of list.querySelectorAll('.selected')) other.classList.remove('selected');
          row.classList.add('selected');
          if (mode === 'file' && entry.kind === 'file') { chosen = entry.path; choose.disabled = false; }
          if (mode === 'folder') chosen = entry.path;
        });
        if (mode === 'file' && entry.kind === 'file') row.addEventListener('dblclick', () => { closeDialog(); done(entry.path); });
        rows.push(row);
      }
      if (current.cut) rows.push(h('div', { class: 'item small', text: 'Only the first entries are listed; type the path above to go on.' }));
      fill(list, rows);
    }
    try {
      const found = await api('/api/places');
      fill(places, found.places.map((place) => h('button', { type: 'button', text: place.name, onclick: () => show(place.path) })));
    } catch (problem) { error.textContent = problem.message; }
    pathBox.addEventListener('keydown', (event) => { if (event.key === 'Enter') show(pathBox.value); });
    choose.addEventListener('click', () => { const value = chosen || (mode === 'folder' ? current && current.path : null); if (value) { closeDialog(); done(value); } });
    openDialog(mode === 'folder' ? 'Choose a folder on this computer' : 'Choose a file on this computer',
      [places, h('div', { class: 'form' }, h('label', { text: 'Folder' }), h('div', { class: 'row' }, pathBox, h('button', { type: 'button', text: 'Go', onclick: () => show(pathBox.value) }))),
        list, error, h('p', { class: 'small', text: mode === 'folder' ? 'Double-click a folder to open it. “Use this folder” takes the folder shown (or the one selected).' : 'Double-click a folder to open it, then choose the file. Evidence images are shown in bold.' })],
      [h('button', { type: 'button', text: 'Cancel', onclick: () => { closeDialog(); done(null); } }), choose]);
    show(start || '');
  }

  function openEvidenceDialog(preset) {
    const values = Object.assign({ image: '', folder: '', examiner: '', case_id: '', evidence_id: '', hash: true, sha256: '' }, preset || {});
    const image = h('input', { type: 'text', value: values.image, placeholder: 'Path of the image file (raw/dd, or the first segment of an E01)' });
    const folder = h('input', { type: 'text', value: values.folder, placeholder: 'Folder for the reports of this case (created if needed)' });
    const examiner = h('input', { type: 'text', value: values.examiner });
    const caseId = h('input', { type: 'text', value: values.case_id });
    const evidenceId = h('input', { type: 'text', value: values.evidence_id });
    const hash = h('input', { type: 'checkbox', checked: values.hash, id: 'open-hash' });
    const sha256 = h('input', { type: 'text', value: values.sha256, placeholder: 'optional: SHA-256 from the acquisition record' });
    const error = h('p', { class: 'error' });
    const collect = () => ({ image: image.value, folder: folder.value, examiner: examiner.value, case_id: caseId.value, evidence_id: evidenceId.value, hash: hash.checked, sha256: sha256.value });
    /* A first suggestion for the case folder, only into a field that is still empty when the answer comes, and only for
       the image still named: a folder the examiner typed meanwhile is kept (until 3.5 the late answer replaced it, and
       the case was opened in the suggested folder). */
    async function suggest() {
      const named = image.value;
      if (!named.trim() || folder.value.trim()) return;
      try {
        const suggested = (await api('/api/suggest?image=' + encodeURIComponent(named))).case_folder;
        if (!folder.value.trim() && image.value === named) folder.value = suggested;
      } catch (problem) { /* the field stays empty */ }
    }
    image.addEventListener('change', suggest);
    const open = h('button', { class: 'primary', type: 'button', text: 'Open' });
    open.addEventListener('click', async () => {
      error.textContent = '';
      open.disabled = true;
      try {
        S.app = await api('/api/case/open', { image_path: image.value.trim(), case_folder: folder.value.trim(),
          options: { hash_image: hash.checked, expected_sha256: sha256.value.trim(), examiner: examiner.value.trim(), case_id: caseId.value.trim(), evidence_id: evidenceId.value.trim() } });
        closeDialog();
        resetView();
        renderAll();
        schedule();
      } catch (problem) { error.textContent = problem.message; open.disabled = false; }
    });
    openDialog('Open evidence', [
      h('div', { class: 'form' },
        h('label', { text: 'Evidence image' }), h('div', { class: 'row' }, image, h('button', { type: 'button', text: 'Browse…', onclick: () => { const kept = collect(); pickPath('file', '', (path) => openEvidenceDialog(Object.assign(kept, path ? { image: path, folder: '' } : {}))); } })),
        h('label', { text: 'Case folder' }), h('div', { class: 'row' }, folder, h('button', { type: 'button', text: 'Browse…', onclick: () => { const kept = collect(); pickPath('folder', '', (path) => openEvidenceDialog(Object.assign(kept, path ? { folder: path } : {}))); } })),
        h('label', { text: 'Examiner' }), examiner, h('label', { text: 'Case number' }), caseId, h('label', { text: 'Evidence item' }), evidenceId,
        h('label', { text: 'Integrity' }), h('div', null, h('label', { htmlFor: 'open-hash' }, hash, ' Hash the image (once per case: the first trace reads the whole image, later traces take the hashes from the case folder while the image file is unchanged; without hashing every report says “evidence not verified”)')),
        h('label', { text: 'Acquisition hash' }), sha256),
      h('p', { class: 'small', text: 'The image is opened read-only and is never changed. Reports, timelines and the console output of every run are written to the case folder - never beside the evidence. A case folder that already holds a case is opened again with its earlier results only with the image that case was made for: its size, volumes, serial numbers and sampled content are compared, not its file name (a moved image keeps its case; another image with the same name is refused).' }),
      error],
      [h('button', { type: 'button', text: 'Cancel', onclick: closeDialog }), open]);
    if (values.image && !values.folder) suggest();
  }

  function optionsDialog() {
    const kase = theCase();
    if (!kase) return;
    const o = kase.options;
    const check = (name, text) => { const box = h('input', { type: 'checkbox', checked: !!o[name], dataset: { name: name } }); return h('label', null, box, ' ' + text); };
    const textbox = (name, placeholder) => h('input', { type: 'text', value: o[name] || '', placeholder: placeholder || '', dataset: { name: name } });
    const lines = (name, placeholder) => h('textarea', { rows: 2, value: (o[name] || []).join('\n'), placeholder: placeholder, dataset: { name: name, list: '1' } });
    const window_ = h('input', { type: 'number', min: 1, value: o.association_window, dataset: { name: 'association_window' } });
    const error = h('p', { class: 'error' });
    const body = h('div', null,
      h('h3', { text: 'Evidence integrity' }),
      h('div', { class: 'checks' }, check('hash_image', 'Hash the image'), check('hash_every_run', 'Hash it again in every run (slow on a large image; otherwise the first run keeps the hashes in the case folder and later runs use them while the image file is unchanged)'), check('allow_integrity_failure', 'Examine the image although its hash differs (every report is marked)')),
      h('div', { class: 'form' }, h('label', { text: 'Acquisition SHA-256' }), textbox('expected_sha256'), h('label', { text: 'Acquisition SHA-1' }), textbox('expected_sha1'), h('label', { text: 'Acquisition MD5' }), textbox('expected_md5')),
      h('h3', { text: 'Audit record' }),
      h('div', { class: 'form' }, h('label', { text: 'Examiner' }), textbox('examiner'), h('label', { text: 'Case number' }), textbox('case_id'), h('label', { text: 'Evidence item' }), textbox('evidence_id')),
      h('h3', { text: 'Evidence sources (a source that is left out is a gap, not a negative finding)' }),
      h('div', { class: 'checks' },
        check('skip_sysmon', 'Leave out the Sysmon log'), check('skip_security_evtx', 'Leave out the Security log'),
        check('skip_prefetch', 'Leave out Prefetch'), check('skip_registry_execution', 'Leave out BAM, Shimcache, Amcache'),
        check('skip_shell_items', 'Leave out shortcuts and Jump Lists'), check('skip_execution', 'Leave out all execution evidence'),
        check('skip_email', 'Leave out e-mail evidence'), check('skip_mailbox_scan', 'Leave out the search of mail stores'),
        check('skip_zip_scan', 'Leave out the search of archives')),
      h('h3', { text: 'Programs that ran when a file appeared' }),
      h('div', { class: 'form' }, h('label', { text: 'Association window (s)' }), h('div', { class: 'row' }, window_, h('span', { class: 'small', text: 'how long before the creation of a file a program start is still listed (default 120)' }))),
      h('h3', { text: 'Evidence files from outside the image (hashed, copied and listed in every report)' }),
      h('div', { class: 'form' },
        h('label', { text: 'Sysmon log (.evtx)' }), textbox('sysmon_evtx', 'used instead of the log inside the image'),
        h('label', { text: 'Exported event logs' }), lines('extra_evtx', 'one path per line'),
        h('label', { text: 'Mail stores' }), lines('mailbox', 'PST, OST, .msg or .eml - one path per line'),
        h('label', { text: 'Work folder' }), textbox('work_dir', 'for temporary copies (default: the system temporary folder)')),
      h('h3', { text: 'Archives' }),
      h('div', { class: 'checks' }, check('archive_reader_in_process', 'Read archives inside the main process when the separate, limited reader cannot be started (NOT for untrusted evidence)')),
      error);
    const save = h('button', { class: 'primary', type: 'button', text: 'Save' });
    save.addEventListener('click', async () => {
      const options = {};
      for (const field of body.querySelectorAll('[data-name]')) {
        const name = field.dataset.name;
        options[name] = field.type === 'checkbox' ? field.checked : (field.dataset.list ? field.value.split('\n').map((line) => line.trim()).filter(Boolean) : field.value);
      }
      try { S.app = await api('/api/case/options', { options: options }); closeDialog(); renderAll(); } catch (problem) { error.textContent = problem.message; }
    });
    openDialog('Options of this case', [h('p', { class: 'small', text: 'These are the options of the command-line tool. They apply to the runs started from now on; every report records the options it was made with.' }), body],
      [h('button', { type: 'button', text: 'Cancel', onclick: closeDialog }), save]);
  }

  function traceByNameDialog() {
    const name = h('input', { type: 'text', placeholder: 'A file name (report.pdf) or a full path (C:\\Users\\Sam\\Downloads\\report.pdf)' });
    const error = h('p', { class: 'error' });
    const go = h('button', { class: 'primary', type: 'button', text: 'Trace' });
    const start = async () => {
      if (!name.value.trim()) { error.textContent = 'Give a file name or a path.'; return; }
      try { await startTrace({ target: name.value.trim(), label: name.value.trim() }); closeDialog(); } catch (problem) { error.textContent = problem.message; }
    };
    go.addEventListener('click', start);
    name.addEventListener('keydown', (event) => { if (event.key === 'Enter') start(); });
    openDialog('Trace by name', [h('div', { class: 'form' }, h('label', { text: 'File' }), name),
      h('p', { class: 'small', text: 'The tool reads the $MFT of every NTFS volume and lists EVERY record that matches - also deleted files and earlier names of a file. A record is singled out only when it is the only match, or the only one that still exists; otherwise each candidate gets its own result and none is “the” answer.' }), error],
      [h('button', { type: 'button', text: 'Cancel', onclick: closeDialog }), go], true);
  }

  /* Trace several files in one run (3.7): the case is opened once and every file listed is traced in it in turn
     (main --batch); each gets the report a run of its own gives. */
  function traceSeveralDialog() {
    const names = h('textarea', { rows: 10, placeholder: 'One file name or full path per line, for example\nC:\\Users\\Sam\\Downloads\\report.pdf\npayload.dll' });
    const count = h('p', { class: 'small' });
    const error = h('p', { class: 'error' });
    const go = h('button', { class: 'primary', type: 'button', text: 'Trace all' });
    const listed = () => Array.from(new Set(names.value.split(/\r?\n/).map((line) => line.trim()).filter((line) => line && !line.startsWith('#'))));
    names.addEventListener('input', () => { const n = listed().length; count.textContent = n ? n + ' file(s) listed' : ''; });
    go.addEventListener('click', async () => {
      const targets = listed();
      if (!targets.length) { error.textContent = 'List one file name or path per line.'; return; }
      try { await startTrace({ targets: targets }); closeDialog(); } catch (problem) { error.textContent = problem.message; }
    });
    openDialog('Trace several files', [h('div', { class: 'form' }, h('label', { text: 'Files' }), names), count,
      h('p', { class: 'small', text: 'The case is read once and every file listed is traced in it in turn, with the options of the case; each file gets the report a run of its own gives (the same findings digest), in a folder of its own. A name is looked for on every volume, as with “Trace by name”: a deleted file whose path a live file holds now is listed in that file\'s report beside it - as a superseded record when the live file took its path at its deletion, otherwise with a verdict of its own (the live file is singled out, and the list of the batch gives its result); to trace the deleted file alone, trace it from its row in the file list. Lines that begin with # are left out; at most 500 files.' }), error],
      [h('button', { type: 'button', text: 'Cancel', onclick: closeDialog }), go], true);
  }

  function findDialog() {
    if (S.volume === null) { messageDialog('Find file', 'Select a volume in the tree first.'); return; }
    const text = h('input', { type: 'search', placeholder: 'Part of a file or folder name' });
    const results = h('div', { class: 'picker' });
    const note = h('p', { class: 'small', text: 'Looks through the folders of ' + volumeName(volumeInfo(S.volume)) + '.' });
    const look = async () => {
      if (text.value.trim().length < 2) { note.textContent = 'Give at least two characters.'; return; }
      note.textContent = 'Searching…';
      try {
        const found = await api('/api/fs/find?volume=' + S.volume + '&q=' + encodeURIComponent(text.value.trim()));
        note.textContent = found.hits.length + ' match(es) among ' + found.visited + ' entries' + (found.stopped_early ? ' - ' + found.stopped_early : '')
          + (found.folders_not_read ? '; ' + found.folders_not_read + ' folder(s) could not be read and were not searched (' + (found.folders_not_read_examples || []).join('; ') + ')' : '')
          + (found.entries_not_read ? '; ' + found.entries_not_read + ' entr(ies) could not be read' : '')
          + '. Deleted files whose folder entry is gone are found by “Trace by name”.';
        fill(results, found.hits.map((hit) => {
          const row = h('div', { class: 'item' + (hit.deleted ? ' deleted' : '') }, h('span', { text: hit.kind === 'folder' ? '\uD83D\uDCC1' : '\uD83D\uDCC4' }),
            h('span', { class: 'name', text: hit.path }), h('span', { class: 'small', text: hit.deleted ? 'deleted' : '' }), h('span', { class: 'small', text: hit.kind === 'folder' ? '' : size(hit.size) }));
          row.addEventListener('click', async () => {
            closeDialog();
            const names = hit.path.split('/').filter(Boolean);
            // The folder of the hit by its record and sequence number; a hit in the root folder has no sequence number.
            const inRoot = hit.parent_sequence === null || hit.parent_sequence === undefined;
            await showFolder(S.volume, inRoot ? null : hit.parent, names.slice(0, -1), inRoot ? null : hit.parent_sequence);
            const entry = S.entries.find((item) => item.record === hit.record && item.name === hit.name);
            if (entry) selectEntry(entry);
          });
          return row;
        }));
      } catch (problem) { note.textContent = problem.message; }
    };
    text.addEventListener('keydown', (event) => { if (event.key === 'Enter') look(); });
    openDialog('Find file by name', [h('div', { class: 'form' }, h('label', { text: 'Name contains' }), h('div', { class: 'row' }, text, h('button', { type: 'button', text: 'Find', onclick: look }))), results, note],
      [h('button', { type: 'button', text: 'Close', onclick: closeDialog })]);
  }

  async function limitationsDialog() {
    let data;
    try { data = await api('/api/limitations'); } catch (problem) { fail(problem); return; }
    openDialog('What the tool cannot show (limitations version ' + data.version + ')', [
      h('p', { text: 'OriginTrace is a research prototype. It has not been validated on real Windows evidence and has not been examined by forensic practitioners independent of the project. A report is an aid to an examiner, who remains responsible for checking the cited records; it is not a statement of fitness for use in court.' }),
      h('h3', { text: 'How to read the labels' }),
      h('dl', { class: 'facts' }, data.labels.map(([name, meaning]) => [h('dt', null, chip(name)), h('dd', { text: meaning })])),
      h('h3', { text: 'Statements printed in every report' }), bullet(data.statements)],
      [h('button', { class: 'primary', type: 'button', text: 'Close', onclick: closeDialog })]);
  }

  // ------------------------------------------------------------------------------------------ tree
  function treeKey(offset, record, sequence) { return offset + ':' + (record === null ? 'root' : record + '-' + sequence); }

  /* A folder other than the root is listed by its record AND its sequence number, as every request about a file of the
     image: a deleted folder whose record holds another folder now is not shown with that folder's entries. */
  async function loadFolders(offset, record, sequence) {
    if (record !== null && (sequence === null || sequence === undefined)) {
      throw new Error('This folder is not shown: its MFT record (' + record + ') has been given to another file or folder since, or could not be read - what the record holds now is not this folder\'s.');
    }
    const key = treeKey(offset, record, sequence);
    const listing = await api('/api/fs/list?volume=' + offset + (record === null ? '' : '&record=' + record + '&sequence=' + sequence));
    const state = S.tree[key] || (S.tree[key] = { expanded: false });
    state.loaded = true;
    state.record = listing.record;
    state.folders = listing.entries.filter((entry) => entry.kind === 'folder');
    return listing;
  }
  /* The record and sequence number of a folder that was shown or listed before, by its path - so that the path above
     the listing can be clicked. */
  function remember(offset, names, record, sequence) { S.known[offset + '|' + names.join('/')] = { record: record, sequence: sequence }; }

  function treeNode(offset, record, names, text, extra) {
    const sequence = record === null ? null : (extra || {}).sequence;
    const key = treeKey(offset, record, sequence);
    const state = S.tree[key] || (S.tree[key] = { expanded: false });
    const isSelected = S.volume === offset && ((record === null && S.path.length === 0 && S.folder !== null)
      || (record !== null && S.folder === record && S.folderSequence === sequence));
    const twist = h('span', { class: 'twist', text: state.loaded && !(state.folders || []).length ? '' : (state.expanded ? '\u25BC' : '\u25B6') });
    const line = h('div', { class: 'node' + (isSelected ? ' selected' : '') + (extra && extra.deleted ? ' deleted' : ''), role: 'treeitem', title: (extra && extra.title) || text },
      twist, h('span', { class: 'icon', text: (extra && extra.icon) || '\uD83D\uDCC1' }), h('span', { class: 'name', text: text }), extra && extra.tag ? h('span', { class: 'tag', text: extra.tag }) : null);
    const toggle = async (event) => {
      if (event) event.stopPropagation();
      state.expanded = !state.expanded;
      if (state.expanded && !state.loaded) { try { await loadFolders(offset, record, sequence); } catch (problem) { state.expanded = false; fail(problem); } }
      renderTree();
    };
    twist.addEventListener('click', toggle);
    line.addEventListener('click', () => showFolder(offset, record, names, sequence));
    line.addEventListener('dblclick', toggle);
    const box = h('div', null, line);
    if (state.expanded && state.folders) {
      box.append(h('div', { class: 'children' }, state.folders.map((folder) =>
        treeNode(offset, folder.record, names.concat([folder.name]), folder.name, { deleted: folder.deleted, sequence: referenceOf(folder) === null ? null : folder.sequence,
          tag: folder.record_reused ? 'deleted, record reused' : (folder.deleted ? 'deleted' : null) }))));
    }
    return box;
  }

  function renderTree() {
    const kase = theCase();
    const tree = $('tree');
    if (!kase) { fill(tree, h('div', { class: 'empty', text: 'No evidence is open.' })); return; }
    const image = h('div', { class: 'node', title: kase.image_path }, h('span', { class: 'twist', text: '\u25BC' }), h('span', { class: 'icon', text: '\uD83D\uDCBD' }), h('span', { class: 'name', text: kase.image_name }));
    const volumes = kase.volumes.map((volume) => treeNode(volume.offset, null, [], (volume.drive_letter ? volume.drive_letter + ': ' : '') + volume.label,
      { icon: '\uD83D\uDDB4', tag: volume.filesystem + (volume.ntfs ? '' : ', browse only'), title: volumeName(volume) + (volume.ntfs ? '' : ' - only NTFS volumes are analysed; this one can be looked at') }));
    fill(tree, image, h('div', { class: 'children' }, volumes));
  }

  // ------------------------------------------------------------------------------------------ listing
  async function showFolder(offset, record, names, sequence) {
    setStatus('Reading the folder…', true);
    try {
      const listing = await loadFolders(offset, record, sequence);
      S.volume = offset; S.folder = listing.record; S.folderSequence = record === null ? null : sequence; S.path = names.slice(); S.entries = listing.entries; S.cut = listing.cut;
      S.unreadable = listing.unreadable || 0; S.unreadableReasons = listing.unreadable_reasons || [];
      remember(offset, names, listing.record, S.folderSequence);
      for (const entry of listing.entries) if (entry.kind === 'folder' && !entry.deleted && referenceOf(entry) !== null) remember(offset, names.concat([entry.name]), entry.record, entry.sequence);
      S.filter = ''; $('filter').value = ''; S.selected = null; S.entryInfo = null;
      const state = S.tree[treeKey(offset, record, sequence)];
      if (state) state.expanded = true;
      renderTree(); renderCrumbs(); renderListing(); renderBar(); renderTabs(); renderBody();
      setStatus('');
    } catch (problem) { setStatus(''); fail(problem); }
  }

  function renderCrumbs() {
    const crumbs = $('crumbs');
    if (S.volume === null) { clear(crumbs); return; }
    const volume = volumeInfo(S.volume);
    const parts = [h('button', { type: 'button', text: volume && volume.drive_letter ? volume.drive_letter + ':' : 'Volume at byte ' + S.volume, onclick: () => showFolder(S.volume, null, []) })];
    S.path.forEach((name, index) => {
      const names = S.path.slice(0, index + 1);
      const known = S.known[S.volume + '|' + names.join('/')];
      parts.push(h('span', { class: 'sep', text: ' \\ ' }));
      parts.push(known === undefined || index === S.path.length - 1 ? h('span', { text: name })
        : h('button', { type: 'button', text: name, onclick: () => showFolder(S.volume, known.record, names, known.sequence) }));
    });
    fill(crumbs, parts);
  }

  function sortedEntries() {
    const wanted = S.filter.toLowerCase();
    const rows = S.entries.filter((entry) => !wanted || entry.name.toLowerCase().includes(wanted));
    const key = S.sort.key, dir = S.sort.dir;
    rows.sort((a, b) => {
      if (key === 'name' && a.kind !== b.kind) return a.kind === 'folder' ? -1 : 1;
      const x = a[key], y = b[key];
      if (x === y) return a.name.localeCompare(b.name);
      if (x === null || x === undefined) return 1;
      if (y === null || y === undefined) return -1;
      return (typeof x === 'string' ? x.localeCompare(y) : (x < y ? -1 : 1)) * dir;
    });
    return rows;
  }

  function renderListing() {
    const body = $('listing-body'), empty = $('listing-empty');
    for (const header of document.querySelectorAll('#listing th')) {
      header.classList.toggle('sorted-asc', header.dataset.sort === S.sort.key && S.sort.dir === 1);
      header.classList.toggle('sorted-desc', header.dataset.sort === S.sort.key && S.sort.dir === -1);
    }
    $('filter').disabled = S.volume === null;
    if (S.volume === null) { clear(body); empty.hidden = false; empty.textContent = theCase() ? 'Select a volume or a folder in the tree.' : 'Open an evidence image to begin: “Open evidence…”.'; return; }
    const rows = sortedEntries();
    empty.hidden = rows.length > 0;
    // Entries that could not be read are counted, never left out without a word (3.5): a folder whose entries all
    // failed was shown as empty.
    // A folder cut at the number of entries read: the filter looks at those only (second review of 3.5).
    empty.textContent = S.entries.length ? (S.cut ? 'No entry among the first ' + S.entries.length + ' entries read matches the filter; this folder holds more, which are not listed.' : 'No entry of this folder matches the filter.')
      : (S.unreadable ? 'None of the ' + S.unreadable + ' entries of this folder could be read (' + S.unreadableReasons.join('; ') + ').' : 'This folder is empty.');
    const shown = rows.slice(0, MAX_ROWS);
    fill(body, shown.map((entry) => {
      const isSelected = S.selected && S.selected.record === entry.record && S.selected.name === entry.name && S.selected.volume === S.volume;
      const row = h('tr', { class: (entry.deleted ? 'deleted ' : '') + (isSelected ? 'selected' : '') },
        h('td', { class: 'name', title: entry.name }, (entry.kind === 'folder' ? '\uD83D\uDCC1 ' : '\uD83D\uDCC4 ') + entry.name),
        h('td', null, entry.deleted || entry.record_reused ? chip(entry.record_reused ? (entry.deleted ? 'deleted, record reused' : 'record reused') : 'deleted', 'bad') : ''),
        h('td', { class: 'num', title: exact(entry.size), text: entry.kind === 'folder' ? '' : size(entry.size) }),
        h('td', { class: 'time', text: plainTime(entry.created) }), h('td', { class: 'time', text: plainTime(entry.modified) }),
        h('td', { class: 'time', text: plainTime(entry.changed) }), h('td', { class: 'time', text: plainTime(entry.accessed) }),
        h('td', { class: 'num', text: entry.record + (entry.sequence !== null && entry.sequence !== undefined ? '-' + entry.sequence : '') }));
      row.addEventListener('click', () => selectEntry(entry));
      row.addEventListener('dblclick', () => { if (entry.kind === 'folder') showFolder(S.volume, entry.record, S.path.concat([entry.name]), referenceOf(entry) === null ? null : entry.sequence); else { selectEntry(entry); setTab('meta'); } });
      row.addEventListener('contextmenu', (event) => { event.preventDefault(); selectEntry(entry); showMenu(event.clientX, event.clientY, entry); });
      return row;
    }));
    if (S.unreadable && rows.length) body.append(h('tr', null, h('td', { colSpan: 8, class: 'small warn', text: S.unreadable + ' entr' + (S.unreadable === 1 ? 'y' : 'ies') + ' of this folder could not be read and ' + (S.unreadable === 1 ? 'is' : 'are') + ' not listed (' + S.unreadableReasons.join('; ') + ').' })));
    if (S.cut) body.append(h('tr', null, h('td', { colSpan: 8, class: 'small warn', text: 'This folder holds more than the ' + S.entries.length + ' entries read; the others are not listed, and the filter does not see them. “Trace by name” reads every record of the volume.' })));
    else if (rows.length > MAX_ROWS) body.append(h('tr', null, h('td', { colSpan: 8, class: 'small', text: 'Only the first ' + MAX_ROWS + ' entries are shown. Use the filter to narrow the list.' })));
  }

  /* Select a row. The result panes then show the run of exactly this file (runOf) or none - never the result of the
     file selected before. The metadata is asked for by record AND sequence number, and an answer that comes back after
     another row was selected is dropped (the token): it belongs to the earlier selection. */
  async function selectEntry(entry) {
    S.selectToken += 1;
    const token = S.selectToken;
    S.selected = Object.assign({ volume: S.volume, path: S.path.concat([entry.name]) }, entry);
    S.entryInfo = null; S.viewer = { offset: 0, stream: null, key: null };
    const run = runOf(S.selected);
    S.runId = run ? run.id : null;
    if (run) ensureReport(run.id);
    if (!['meta', 'hex', 'text'].includes(S.tab)) S.tab = 'meta';
    renderListing(); renderBar(); renderTabs(); renderRuns(); renderBody();
    if (referenceOf(S.selected) === null) return;
    try {
      const info = await api('/api/fs/entry?volume=' + S.selected.volume + '&record=' + entry.record + '&sequence=' + entry.sequence);
      if (token === S.selectToken) { S.entryInfo = info; renderBody(); }
    } catch (problem) { if (token === S.selectToken) { S.entryInfo = { problem: problem.message }; renderBody(); } }
  }

  function showMenu(x, y, entry) {
    const menu = $('menu');
    const volume = volumeInfo(S.volume);
    const canTrace = entry.kind === 'file' && volume && volume.ntfs && referenceOf(entry) !== null;
    fill(menu,
      h('button', { type: 'button', text: 'Trace origin of this file', disabled: !canTrace, onclick: () => { hideMenu(); traceSelected(); } }),
      h('button', { type: 'button', text: 'File metadata', onclick: () => { hideMenu(); setTab('meta'); } }),
      h('button', { type: 'button', text: 'View content (hex)', disabled: entry.kind !== 'file', onclick: () => { hideMenu(); setTab('hex'); } }),
      h('button', { type: 'button', text: 'View content (text)', disabled: entry.kind !== 'file', onclick: () => { hideMenu(); setTab('text'); } }),
      entry.kind === 'folder' ? h('button', { type: 'button', text: 'Open this folder', onclick: () => { hideMenu(); showFolder(S.volume, entry.record, S.path.concat([entry.name]), referenceOf(entry) === null ? null : entry.sequence); } }) : null);
    menu.hidden = false;
    menu.style.left = Math.min(x, window.innerWidth - 240) + 'px';
    menu.style.top = Math.min(y, window.innerHeight - 170) + 'px';
  }
  function hideMenu() { $('menu').hidden = true; }

  // ------------------------------------------------------------------------------------------ runs
  async function startTrace(request) {
    const run = await api('/api/trace', request);
    S.runId = run.id; S.tab = 'log'; S.consoleLines[run.id] = []; S.consolePos[run.id] = 0; S.consoleDone[run.id] = false;
    await refresh();
    schedule();
  }

  /* Trace the selected file: the tool is told its volume and its record AND sequence number (--record R-S), a deleted
     file included - the sequence number its record has now, while the record still describes it. A row without one
     (its record holds another file now) is not traced by record: "--record R" alone would take whatever file the
     record holds now. */
  async function traceSelected() {
    const entry = S.selected;
    if (!entry || entry.kind !== 'file') return;
    if (referenceOf(entry) === null) { messageDialog('This name is not traced by its record', unidentified(entry)); return; }
    const orphan = entry.path.includes('$OrphanFiles');
    const request = { volume: entry.volume, record: entry.record, sequence: entry.sequence, label: windowsPath(entry.volume, entry.path),
      target: entry.deleted || orphan ? entry.name : windowsPath(entry.volume, entry.path) };
    try { await startTrace(request); } catch (problem) { fail(problem); }
  }

  async function ensureReport(id) {
    const run = runById(id);
    if (run && run.kind === 'batch' && run.state === 'finished' && !S.batch[id]) {
      // 3.7: a batch run - the list of the files it traced, with the result of each (batch.json).
      try { S.batch[id] = await api('/api/run/' + id + '/batch'); } catch (problem) { S.batch[id] = { problem: problem.message }; }
      if (S.runId === id) renderBody();
      return;
    }
    if (!run || run.state !== 'finished' || S.reports[id] || run.kind !== 'trace') return;
    try { S.reports[id] = await api('/api/run/' + id + '/result'); if (S.runId === id) renderBody(); } catch (problem) { S.reports[id] = { problem: problem.message }; }
  }
  /* The report of one file of a batch run, by its place in the batch; kept under "run id#place". */
  async function ensureBatchReport(run, position) {
    const key = run.id + '#' + position;
    if (S.reports[key]) return;
    S.reports[key] = { loading: true };
    try { S.reports[key] = await api('/api/run/' + run.id + '/batchfile/' + position + '/report.json'); } catch (problem) { S.reports[key] = { problem: problem.message }; }
    if (S.runId === run.id && S.batchItem[run.id] === position) renderBody();
  }

  function runState(run) {
    if (run.state === 'queued') return chip('waiting', 'plain');
    if (run.state === 'running') return h('span', null, h('span', { class: 'spinner' }), ' running');
    if (run.state === 'cancelled') return chip('cancelled', 'gap');
    if (run.state === 'failed' || run.state === 'interrupted') return chip(run.state, 'bad');
    const summary = run.summary || {};
    if (run.kind === 'overview') return chip('described', 'read');
    if (summary.run_state === 'complete') return chip('complete', 'read');
    if (summary.run_state === 'complete_reduced_coverage') return chip('complete, reduced coverage', 'gap');
    return chip(String(summary.run_state || 'ended').replace(/_/g, ' '), 'bad');
  }

  function renderRuns() {
    const kase = theCase();
    const list = $('runs');
    const runs = kase ? kase.runs.slice().reverse() : [];
    $('runs-count').textContent = runs.length ? '(' + runs.length + ')' : '';
    if (!runs.length) { fill(list, h('div', { class: 'empty', text: kase ? 'No file has been traced yet. Select a file and choose “Trace origin of selected file”.' : '' })); return; }
    fill(list, runs.map((run) => {
      const summary = run.summary || {};
      const row = h('div', { class: 'run' + (run.id === S.runId ? ' selected' : ''), title: run.label },
        h('div', { class: 'title', text: (run.kind === 'overview' ? 'Case overview' : run.kind === 'batch' ? String(run.label) : String(run.label || run.target).split('\\').pop()) }),
        (run.kind === 'trace' || run.kind === 'batch') && summary.verdict ? h('div', { class: 'verdict', text: summary.verdict }) : null,
        h('div', { class: 'meta' }, runState(run), summary.label ? chip(summary.label) : null, run.identity_warning ? chip('other image', 'bad') : null,
          run.image_unverified ? chip('image not recorded', 'gap') : null, h('span', { text: '#' + run.number + ' ' + (run.finished || run.started || run.queued || '') })));
      row.addEventListener('click', () => { S.runId = run.id; S.tab = run.kind === 'overview' ? 'overview' : (active(run) || run.state !== 'finished' ? 'log' : 'origin'); ensureReport(run.id); renderRuns(); renderTabs(); renderBody(); });
      return row;
    }));
  }

  // ------------------------------------------------------------------------------------------ bar, tabs
  function renderBar() {
    const kase = theCase();
    const volume = S.selected ? volumeInfo(S.selected.volume) : null;
    $('btn-trace').disabled = !(kase && S.selected && S.selected.kind === 'file' && volume && volume.ntfs && referenceOf(S.selected) !== null);
    $('btn-trace').title = S.selected && volume && !volume.ntfs ? 'Only files on NTFS volumes can be traced'
      : (S.selected && referenceOf(S.selected) === null ? 'The record of this name ' + (S.selected.record_reused ? 'holds another file now' : 'could not be read') + ': use “Trace by name…”' : 'Work out where the selected file came from');
    for (const id of ['btn-trace-name', 'btn-trace-batch', 'btn-overview', 'btn-options', 'btn-close']) $(id).disabled = !kase;
    $('btn-find').disabled = !kase || S.volume === null;
    $('btn-open').disabled = !!kase;
    $('version').textContent = S.app ? S.app.tool.version : '';
    const right = $('status-right');
    if (!S.app) { clear(right); return; }
    fill(right, kase ? h('span', { title: kase.folder, text: 'Case folder: ' + kase.folder + '   |   ' }) : null,
      h('span', { title: 'SHA-256 of the tool\'s own code, as every report states it', text: S.app.tool.name + ' ' + S.app.tool.version + ' - code ' + String(S.app.tool.code_sha256).slice(0, 12) + '…' }));
  }

  function setTab(name) { S.tab = name; renderTabs(); renderBody(); }

  function renderTabs() {
    const bar = $('tabs');
    const parts = [];
    for (const [group, tabs] of TABS) {
      parts.push(h('span', { class: 'group', text: group }));
      for (const [name, text] of tabs) parts.push(h('button', { type: 'button', role: 'tab', class: S.tab === name ? 'active' : null, text: text, onclick: () => setTab(name) }));
    }
    fill(bar, parts);
  }

  // ------------------------------------------------------------------------------------------ detail: case overview
  // What a source could not examine, by name and reason (3.6: the review of the team's report found the Jump Lists and the
// archives meant by "see the artifact status list" named in no table of the front end).
function notExamined(entry) {
  const items = entry.unexamined || [];
  const lines = items.slice(0, 10).map((item) => ' | not examined: ' + item.path + (item.allocated === false ? ' (deleted record)' : '') + ' - ' + item.reason);
  const more = (entry.unexamined_total || 0) - Math.min(10, items.length);
  return lines.join('') + (more > 0 ? ' | ... and ' + more + ' more (see the JSON report)' : '');
}

function stateChip(state) {
    const good = state === 'analysed' || state === 'analysed_no_results';
    return chip(String(state).replace(/_/g, ' '), good ? 'read' : (state === 'absent' || state === 'skipped' ? 'plain' : 'gap'));
  }

  /* What the case keeps of the identity of its image (gui/browse.py image_identity), in words. */
  function identityText(identity) {
    if (!identity || !identity.sampled_sha256) return null;
    const parts = ['format and media size', 'volumes (start, size, NTFS serial number)'].concat(identity.segments ? ['E01 segment files'] : [],
      identity.stored_hashes ? ['acquisition hashes stored in the E01'] : [], ['SHA-256 of ' + (identity.sample ? identity.sample[0] + ' ' : '') + 'places sampled over the image and of the start of the $MFT of each NTFS volume']);
    return 'compared whenever this case folder is opened (not the file name or path): ' + parts.join(', ') + '. '
      + (identity.sha256 ? 'SHA-256 of the whole image: ' + identity.sha256 + ' (stated by ' + identity.sha256_from + '); a run that states another one is marked.'
        : 'The SHA-256 of the whole image is added by the first run that hashes it; until then an image that differs only outside the sampled places is not told apart.');
  }

  function renderOverview() {
    const kase = theCase();
    if (!kase) return [h('div', { class: 'empty' }, 'No evidence is open. ', h('button', { class: 'link', type: 'button', text: 'Open evidence…', onclick: () => openEvidenceDialog() }))];
    const out = [h('h3', { text: 'Evidence image' })];
    const info = kase.image_info || {};
    for (const run of kase.runs.filter((item) => item.identity_warning)) out.push(h('div', { class: 'banner bad', text: 'Result #' + run.number + ' examined another image than this case was made for: ' + run.identity_warning + '.' }));
    const earlierPaths = (kase.image_paths || []).filter((entry) => entry.path !== kase.image_path).map((entry) => entry.path + ' (first opened ' + entry.first_opened + ')');
    out.push(facts([['File', kase.image_path], ['Opened before from', earlierPaths], ['Format', info.format_detail || info.format], ['Media size', info.media_size ? exact(info.media_size) : null],
      ['Partition table', info.partition_table], ['Case folder', kase.folder], ['Opened', kase.opened], ['Identity of the image', identityText(kase.image_identity)],
      ['Image hashing', kase.options.hash_image ? (kase.options.hash_every_run ? 'in every run' : 'once per case (the hashes are kept in the case folder and used again while the image file is unchanged)') + (kase.options.expected_sha256 ? ', compared with the acquisition SHA-256' : ' (no acquisition hash given: reports say “not verified”)') : 'switched off: every report says “evidence not verified”']]));
    for (const part of info.partitions_not_readable || []) out.push(h('div', { class: 'banner', text: 'Partition at byte ' + part.offset + ' (' + part.label + ') is not analysed: ' + part.reason }));
    out.push(h('h3', { text: 'Volumes' }));
    const overview = kase.overview;
    const described = overview && overview.case ? overview.case : null;
    const byOffset = {};
    for (const volume of (described && described.volumes) || []) byOffset[volume.offset] = volume;
    out.push(table(['Drive letter', 'Label', 'File system', 'Starts at byte', 'Size', 'NTFS serial', 'How the letter is known'],
      kase.volumes.map((volume) => [volume.drive_letter ? volume.drive_letter + ':' : (volume.ntfs ? 'not established' : '-'), volume.label, volume.filesystem + (volume.ntfs ? '' : ' (browse only)'),
        volume.offset, size(volume.size_bytes), volume.serial || '', (byOffset[volume.offset] || {}).drive_letter_basis || ''])));
    const pending = kase.runs.find((run) => run.kind === 'overview' && active(run));
    const failed = kase.runs.slice().reverse().find((run) => run.kind === 'overview' && run.state !== 'finished' && !active(run));
    if (!described) {
      if (pending) out.push(h('div', { class: 'banner info' }, h('span', { class: 'spinner' }), ' The case is being described: the tool reads the registry, the event logs and the execution artifacts of every volume - as it does for every trace. Folders can be looked at meanwhile.'));
      else if (failed) out.push(h('div', { class: 'banner bad', text: 'The case could not be described (' + (failed.meaning || failed.state) + '). See the run log of “Case overview” in the results. Files can still be traced.' }));
      else if (!kase.volumes.some((volume) => volume.ntfs)) out.push(h('div', { class: 'banner', text: 'This image holds no NTFS volume. The tool traces files on NTFS volumes only.' }));
      return out;
    }
    const lettersOut = Object.entries(described.drive_letters_not_in_image || {});
    if (lettersOut.length) out.push(h('p', { class: 'small', text: 'Drive letters of this system that are not volumes of the image: ' + lettersOut.map(([letter, why]) => letter + ': (' + why + ')').join('; ') }));
    for (const note of described.notes || []) out.push(h('p', { class: 'small', text: note }));
    const coverage = overview.evidence_coverage || {};
    out.push(h('h3', { text: 'Evidence sources' }));
    out.push(h('p', null, chip('coverage: ' + coverage.state, coverage.state === 'full' ? 'read' : 'gap'), ' ' + (coverage.meaning || '') + '. ' + coverage.read_in_full + ' of ' + coverage.sources + ' listed source(s) were read in full.'));
    if ((coverage.not_read_in_full || []).length) out.push(h('div', { class: 'banner', text: 'Present but not read in full: ' + coverage.not_read_in_full.map((entry) => entry.artifact + ' (' + String(entry.state).replace(/_/g, ' ') + ')').join('; ') + '. A trace of this image will end as “complete with reduced evidence coverage”.' }));
    out.push(table(['Evidence source', 'Where', 'Volume', 'State', 'Detail'], (described.artifact_status || []).map((entry) =>
      [entry.artifact, entry.source || '', entry.volume_offset === undefined || entry.volume_offset === null ? '' : 'byte ' + entry.volume_offset, stateChip(entry.state), (entry.meaning || '') + (entry.detail ? ': ' + entry.detail : '') + notExamined(entry)])));
    out.push(h('p', { class: 'small', text: 'A source that is absent, damaged, unsupported, incomplete or left out is a gap: nothing is concluded from the lack of records in it.' }));
    const clock = described.clock || {};
    out.push(h('h3', { text: 'System clock and time zone' }));
    if (!clock.examined) out.push(h('p', { text: 'Changes of the system clock could not be checked: ' + (clock.reason || 'the Security log was not read') + '.' }));
    else {
      out.push(h('p', { text: (clock.changes || []).length + ' recorded change(s) of 2 s or more (Security event 4616)' + (clock.log_first_record_utc ? ', in a log that spans ' + clock.log_first_record_utc + ' to ' + clock.log_last_record_utc : '') + '.' }));
      out.push(bullet((clock.changes || []).map((change) => 'from ' + change.previous_utc + ' to ' + change.new_utc + (change.process ? ' by ' + change.process : ''))));
      if (clock.note) out.push(h('p', { class: 'small', text: clock.note }));
    }
    for (const zone of described.time_zones || []) out.push(h('p', { class: 'small', text: 'Time zone in the SYSTEM hive of the volume at byte ' + zone.volume_offset + ': ' + (zone.zone_name || 'not named') + (zone.utc_offset ? ' (' + zone.utc_offset + ')' : '') + '. All times in this program and in its reports are UTC.' }));
    return out;
  }

  // ------------------------------------------------------------------------------------------ detail: selected file
  function fileHeader() {
    const entry = S.selected;
    const volume = volumeInfo(entry.volume);
    const traceable = entry.kind === 'file' && volume && volume.ntfs && referenceOf(entry) !== null;
    const why = entry.kind === 'folder' ? '  A folder is not traced; select a file.' : (!(volume && volume.ntfs) ? '  Only files on NTFS volumes can be traced.'
      : '  Its record ' + (entry.record_reused ? 'holds another file now' : 'could not be read') + ': “Trace by name…” lists every record of this name.');
    return h('div', { class: 'card' },
      h('div', { class: 'verdict', text: entry.name }),
      h('div', { class: 'mono', text: windowsPath(entry.volume, entry.path) + (volume && !volume.drive_letter ? '   (volume at byte ' + entry.volume + ')' : '') }),
      h('p', null, h('button', { class: 'primary', type: 'button', text: 'Trace origin of this file', disabled: !traceable, onclick: traceSelected }),
        traceable ? null : h('span', { class: 'small', text: why })));
  }

  function renderMeta() {
    if (!S.selected) return [h('div', { class: 'empty', text: 'Select a file in the list above to see what the file system records about it.' })];
    const entry = S.selected, info = S.entryInfo;
    const out = [fileHeader()];
    if (referenceOf(entry) === null) { out.push(h('div', { class: 'banner bad', text: unidentified(entry) })); return out; }
    if (!info) { out.push(h('p', null, h('span', { class: 'spinner' }), ' Reading the record…')); return out; }
    if (info.problem) { out.push(h('div', { class: 'banner bad', text: 'The record could not be read: ' + info.problem })); return out; }
    out.push(h('h3', { text: 'File-system record' }));
    // The server handed out the record only because its sequence number is still the one of this row's file.
    out.push(facts([['MFT record', info.record + (info.sequence !== null ? ' (sequence ' + info.sequence + ')' : '')],
      ['Record in use', info.in_use ? 'yes' : 'no - the file is deleted; by its sequence number, its record has not been given to another file since'],
      ['Kind', info.kind], ['Size', exact(info.size)], ['Created', info.created], ['Modified', info.modified], ['Record changed', info.changed], ['Accessed', info.accessed],
      ['Hard links', info.links], ['Listed in the folder as', entry.deleted ? (info.in_use ? 'deleted - the name was removed, but the file it named still exists (under another name or in another folder)' : 'deleted') : 'existing']]));
    out.push(h('p', { class: 'small', text: 'These are the $STANDARD_INFORMATION times as stored. A program can set them; the report of a trace says which times a conclusion rests on and compares them with the change journal.' }));
    if (info.zone_identifier !== null && info.zone_identifier !== undefined) {
      out.push(h('h3', { text: 'Mark-of-the-Web (Zone.Identifier stream)' }));
      out.push(h('pre', { class: 'text', text: info.zone_identifier }));
      out.push(h('p', { class: 'small', text: 'The mark says that the content came from another zone and may name a URL. It does not say who wrote it; an extractor copies the mark of an archive onto the files it extracts.' }));
    }
    out.push(h('h3', { text: 'Data streams' }));
    out.push(info.streams.length ? table(['Stream', 'Size', 'Stored'], info.streams.map((stream) => [stream.name || '(main content)', exact(stream.size), stream.resident ? 'in the record itself' : 'in clusters of the volume']))
      : h('p', { class: 'small', text: 'No $DATA stream.' }));
    out.push(h('details', null, h('summary', { text: 'All attributes of the record (' + info.attributes.length + ')' }),
      table(['Attribute', 'Name', 'Size', 'Stored'], info.attributes.map((item) => [item.type_name, item.name, exact(item.size), item.resident ? 'resident' : 'non-resident']))));
    for (const problem of info.problems || []) out.push(h('div', { class: 'banner', text: problem }));
    return out;
  }

  function hexDump(bytes, base) {
    const lines = [];
    for (let row = 0; row < bytes.length; row += 16) {
      const slice = bytes.subarray(row, row + 16);
      let hex = '', text = '';
      for (let index = 0; index < 16; index += 1) {
        if (index < slice.length) { hex += slice[index].toString(16).padStart(2, '0') + ' '; text += slice[index] >= 32 && slice[index] < 127 ? String.fromCharCode(slice[index]) : '.'; }
        else hex += '   ';
        if (index === 7) hex += ' ';
      }
      lines.push((base + row).toString(16).padStart(10, '0') + '  ' + hex + ' |' + text + '|');
    }
    return lines.join('\n');
  }
  function decodeText(bytes) {
    let utf16 = bytes.length >= 2 && bytes[0] === 0xFF && bytes[1] === 0xFE;
    if (!utf16 && bytes.length >= 64) { let zeros = 0; for (let index = 1; index < Math.min(bytes.length, 2048); index += 2) if (bytes[index] === 0) zeros += 1; utf16 = zeros > Math.min(bytes.length, 2048) / 2 * 0.6; }
    const text = new TextDecoder(utf16 ? 'utf-16le' : 'utf-8', { fatal: false }).decode(bytes);
    return { text: text.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '\u00B7'), encoding: utf16 ? 'UTF-16 (little endian)' : 'UTF-8' };
  }
  function bytesOf(hex) { const out = new Uint8Array(hex.length / 2); for (let index = 0; index < out.length; index += 1) out[index] = parseInt(hex.substr(index * 2, 2), 16); return out; }

  function renderViewer(mode) {
    if (!S.selected) return [h('div', { class: 'empty', text: 'Select a file in the list above to look at its content.' })];
    const entry = S.selected;
    if (entry.kind !== 'file') return [fileHeader(), h('p', { class: 'small', text: 'A folder has no content to show.' })];
    if (referenceOf(entry) === null) return [fileHeader(), h('div', { class: 'banner bad', text: unidentified(entry) })];
    const page = mode === 'hex' ? PAGE_HEX : PAGE_TEXT;
    const key = [entry.volume, entry.record, entry.sequence, S.viewer.stream, S.viewer.offset, mode].join('|');
    const out = [fileHeader()];
    const streams = (S.entryInfo && S.entryInfo.streams) || [];
    const choice = h('select', { 'aria-label': 'Data stream' }, [h('option', { value: '', text: '(main content)' })].concat(streams.filter((stream) => stream.name).map((stream) => h('option', { value: String(stream.id), text: ':' + stream.name }))));
    choice.value = S.viewer.stream === null ? '' : String(S.viewer.stream);
    choice.addEventListener('change', () => { S.viewer = { offset: 0, stream: choice.value === '' ? null : Number(choice.value), key: null }; renderBody(); });
    const data = S.viewer.key === key ? S.viewer.data : null;
    const move = (offset) => { S.viewer.offset = Math.max(0, offset); S.viewer.key = null; renderBody(); };
    const total = data ? data.size : null;
    out.push(h('div', { class: 'viewer-bar' }, h('span', { text: 'Stream' }), choice,
      h('button', { type: 'button', text: '\u25C0 Previous', disabled: S.viewer.offset === 0, onclick: () => move(S.viewer.offset - page) }),
      h('button', { type: 'button', text: 'Next \u25B6', disabled: !data || data.end, onclick: () => move(S.viewer.offset + page) }),
      h('span', { class: 'small', text: data ? 'bytes ' + S.viewer.offset + ' to ' + (S.viewer.offset + data.bytes.length) + ' of ' + total : '' }),
      entry.deleted ? chip('deleted: the clusters may have been reused', 'gap') : null));
    if (!data) {
      out.push(h('p', null, h('span', { class: 'spinner' }), ' Reading…'));
      // Asked by record AND sequence number; an answer that comes back after another row was selected is dropped.
      const token = S.selectToken;
      api('/api/fs/content?volume=' + entry.volume + '&record=' + entry.record + '&sequence=' + entry.sequence + '&offset=' + S.viewer.offset + '&length=' + page + (S.viewer.stream === null ? '' : '&stream=' + S.viewer.stream))
        .then((piece) => { if (token !== S.selectToken) return; S.viewer.key = key; S.viewer.data = { bytes: bytesOf(piece.data), size: piece.size, end: piece.end }; if (S.tab === mode) renderBody(); })
        .catch((problem) => { if (token !== S.selectToken) return; S.viewer.key = key; S.viewer.data = { bytes: new Uint8Array(0), size: 0, end: true, problem: problem.message }; if (S.tab === mode) renderBody(); });
      return out;
    }
    if (data.problem) { out.push(h('div', { class: 'banner bad', text: 'The content could not be read: ' + data.problem })); return out; }
    if (!data.bytes.length) { out.push(h('p', { class: 'small', text: 'No content (0 bytes).' })); return out; }
    if (mode === 'hex') out.push(h('pre', { class: 'hex', text: hexDump(data.bytes, S.viewer.offset) }));
    else { const decoded = decodeText(data.bytes); out.push(h('p', { class: 'small', text: 'Shown as ' + decoded.encoding + '; bytes that are no text are shown as \u00B7. Nothing of this content is run or interpreted.' }), h('pre', { class: 'text', text: decoded.text })); }
    return out;
  }

  // ------------------------------------------------------------------------------------------ detail: result of a run
  function noRun(what) {
    return [h('div', { class: 'empty', text: theCase() ? 'No result is selected. Select a file and choose “Trace origin of selected file”, or pick a result on the left to see its ' + what + '.' : 'No evidence is open.' })];
  }
  /* The line above every view of a run, with what the case knows about the image the run examined. */
  function runHeader(run) {
    return [h('p', { class: 'small' }, 'Result #' + run.number + ' - ', h('span', { class: 'mono', text: run.label || run.target || '' }), ' - ', runState(run), run.meaning ? ' ' + run.meaning : ''),
      run.identity_warning ? h('div', { class: 'banner bad', text: 'NOT THE IMAGE THIS CASE WAS MADE FOR: ' + run.identity_warning + '.' }) : null,
      run.image_unverified ? h('div', { class: 'banner', text: 'This run was made before the case kept the identity of its image (OriginTrace before 3.5): the case does not show which image it examined - its report does (image path and, when hashed, SHA-256). It is not shown as the result of a file selected in the list.' }) : null];
  }
  /* The list of the files of a batch run with the result of each (3.7); "Show" opens a file's result in the same views
     as the result of a run of its own. */
  function batchList(run, batch) {
    const files = batch.files || [];
    const out = [h('p', { text: files.length + ' file(s) traced in the case opened once; each report is the one a run of its own gives (the same findings digest). ' +
      'Opening the case took ' + batch.shared_seconds + ' s of the ' + batch.run_seconds + ' s of the batch.' })];
    out.push(table(['', 'No.', 'File', 'Result', 'Label', 'Run status', 'Exit status'], files.map((item) => [
      item.error ? '' : h('button', { type: 'button', class: 'batch-show', text: 'Show', onclick: () => { S.batchItem[run.id] = item.position; renderBody(); } }),
      String(item.position), h('span', { class: 'mono', text: item.target }),
      item.error ? 'not traced: ' + item.error : (item.verdict || (item.records_analysed ? item.records_analysed + ' records match; none is singled out' : 'No record of the file was found')),
      item.label ? chip(item.label) : '', String(item.run_status || '').replace(/_/g, ' '), String(item.exit_status)])));
    return out;
  }
  /* The line above the result of one file of a batch: which file it is, and the way back to the list or on to the next. */
  function batchHeader(run, batch, position) {
    const files = batch.files || [];
    const at = files.findIndex((item) => item.position === position);
    const step = (offset) => { for (let index = at + offset; index >= 0 && index < files.length; index += offset) if (!files[index].error) return files[index].position; return null; };
    const previous = step(-1), next = step(1);
    return h('div', { class: 'banner info batch-file' }, 'File ' + position + ' of ' + files.length + ' of this batch: ', h('span', { class: 'mono', text: (files[at] || {}).target || '' }), ' ',
      h('button', { type: 'button', text: 'All files of the batch', onclick: () => { S.batchItem[run.id] = null; renderBody(); } }),
      previous ? h('button', { type: 'button', text: 'Previous file', onclick: () => { S.batchItem[run.id] = previous; renderBody(); } }) : null,
      next ? h('button', { type: 'button', text: 'Next file', onclick: () => { S.batchItem[run.id] = next; renderBody(); } }) : null);
  }
  function currentReport(what) {
    const run = runById(S.runId);
    if (!run) return { out: noRun(what) };
    if (run.kind === 'batch' && run.state === 'finished') {
      const batch = S.batch[run.id];
      if (!batch) { ensureReport(run.id); return { out: [runHeader(run), h('p', null, h('span', { class: 'spinner' }), ' Reading the list of files…')] }; }
      if (batch.problem) return { out: [runHeader(run), h('div', { class: 'banner bad', text: batch.problem })] };
      const position = S.batchItem[run.id];
      if (!position) return { out: [runHeader(run)].concat(batchList(run, batch)) };
      const key = run.id + '#' + position, head = [runHeader(run), batchHeader(run, batch, position)];
      const report = S.reports[key];
      if (!report || report.loading) { ensureBatchReport(run, position); return { out: head.concat(h('p', null, h('span', { class: 'spinner' }), ' Reading the report…')) }; }
      if (report.problem) return { out: head.concat(h('div', { class: 'banner bad', text: report.problem })) };
      return { run: run, report: report, key: key, head: head, position: position };
    }
    if (run.kind === 'overview') return { out: [runHeader(run), h('p', { text: 'This run described the case; its result is shown under “Evidence overview”. Its console output is under “Run log”.' })] };
    if (active(run)) return { out: [runHeader(run), h('div', { class: 'banner info' }, h('span', { class: 'spinner' }), ' The tool is working. Its output is under “Run log”.')] };
    if (run.state !== 'finished') return { out: [runHeader(run), h('div', { class: 'banner bad', text: 'This run did not end with a report: ' + (run.meaning || run.state) + '. See “Run log”.' })] };
    const report = S.reports[run.id];
    if (!report) { ensureReport(run.id); return { out: [runHeader(run), h('p', null, h('span', { class: 'spinner' }), ' Reading the report…')] }; }
    if (report.problem) return { out: [runHeader(run), h('div', { class: 'banner bad', text: report.problem })] };
    return { run: run, report: report, key: run.id, head: [runHeader(run)] };
  }
  function originsOf(report) {
    const list = [];
    (report.volumes || []).forEach((volume) => (volume.origin || []).forEach((origin) => list.push({ volume: volume, origin: origin })));
    list.sort((a, b) => (b.origin.primary ? 1 : 0) - (a.origin.primary ? 1 : 0));
    return list;
  }

  function statusBanners(report) {
    const out = [];
    const integrity = ((report.evidence || {}).integrity) || {};
    const status = report.run_status || {};
    if (integrity.state === 'failed') out.push(h('div', { class: 'banner bad', text: 'EVIDENCE INTEGRITY FAILURE: ' + integrity.reason + '. ' + (status.state === 'stopped' ? 'Nothing was analysed.' : 'The image was examined because the investigator asked for it; every result below is derived from evidence that failed verification.') }));
    else if (integrity.state === 'verified_earlier') out.push(h('div', { class: 'banner', text: 'EVIDENCE VERIFIED WITH A HASH FROM AN EARLIER RUN - THE IMAGE WAS NOT HASHED AGAIN IN THIS RUN: ' + integrity.reason + '. This run checked only the path, size and modification time of the image\'s file(s), not their content.' }));
    else if (integrity.state === 'unverified') out.push(h('div', { class: 'banner', text: 'EVIDENCE NOT VERIFIED: ' + integrity.reason + '. The findings describe the image as it was read; that it is the evidence as acquired has not been checked.' }));
    if (status.state === 'complete_reduced_coverage') out.push(h('div', { class: 'banner', text: 'RUN COMPLETE WITH REDUCED EVIDENCE COVERAGE: ' + (status.notes || []).join(' ') }));
    else if (status.state && status.state !== 'complete') out.push(h('div', { class: 'banner bad', text: 'RUN ' + String(status.state).toUpperCase() + ': ' + status.meaning + '. ' + (status.notes || []).join(' ') }));
    return out;
  }

  const HOP_TITLES = { acquisition: 'How it arrived', archive: 'Extracted from an archive', creator: 'Written by a program', email: 'E-mail attachment',
    copy: 'Copied from an earlier file', association: 'Programs that ran when it appeared', unknown: 'Origin not established', stop: 'The chain stops here' };

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const LABEL_COLOURS = { corroborated: '#1e6b3a', 'directly recorded': '#1f4e79', inferred: '#c58a12', indeterminate: '#7a2330' };

  function svg(tag, attrs, ...children) {
    // An SVG element of the chain graph: attributes as given, children appended; a text is added as text, never as markup
    // (file names and addresses come from the evidence).
    const node = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attrs || {})) if (value !== null && value !== undefined) node.setAttribute(key, String(value));
    for (const child of children) if (child !== null && child !== undefined) node.append(child);
    return node;
  }

  function shortName(text) {
    // The last part of a path or address, cut to fit a node of the graph; the whole text is in the node's tooltip.
    const value = String(text || '');
    const last = value.split(/[\\/]/).filter(Boolean).pop() || value;
    return last.length > 52 ? last.slice(0, 49) + '...' : last;
  }

  function chainEnd(hop) {
    // Where the last step of a chain leads, as [what it is, its full text]: the address a download came from, the mail page or
    // client, the program that wrote the file, the file it was copied from, the archive - or that the origin is not established.
    if (hop.kind === 'acquisition') {
      const url = (hop.source_urls || [])[0];
      if (!url) return ['Internet - no source address recorded', 'the Internet (no source address recorded)'];
      let host = '';
      try { host = new URL(url).host; } catch (error) { host = ''; }
      return ['Web address: ' + (host ? host + ' / ' : '') + shortName(url), url];
    }
    if (hop.kind === 'email') {
      const page = (hop.saved_from_pages || [])[0];
      const text = page ? (page.service || 'a mail page') : ((hop.clients || [])[0] || 'e-mail');
      return [(page ? 'Mail page: ' : 'E-mail: ') + text, text];
    }
    if (hop.kind === 'creator') return ['Program: ' + shortName(hop.creator_image || 'not identified'), hop.creator_image || 'a program'];
    if (hop.kind === 'copy') return ['Earlier file: ' + shortName(hop.copied_from || 'not identified'), hop.copied_from || 'an earlier file'];
    if (hop.kind === 'archive') return ['Archive: ' + shortName(hop.extracted_from || 'not identified'), hop.extracted_from || 'an archive'];
    if (hop.kind === 'association') return ['A program - a lead, not a recorded write', 'a program (a lead, not a recorded write)'];
    return ['Origin not established', 'origin not established'];
  }

  function weighs(hop) {
    // What weighs on a step, counted for its edge: conflicts, anomalies, records whose meaning is not established, other
    // explanations. Empty when nothing does.
    const contradictions = hop.contradictions || [];
    const conflicts = contradictions.filter((item) => typeof item === 'string' || item.kind === 'conflict').length;
    const parts = [[conflicts, 'conflict', 'conflicts'], [contradictions.length - conflicts, 'anomaly', 'anomalies'],
      [(hop.not_established || []).length, 'not established', 'not established'], [(hop.alternatives || []).length, 'other explanation', 'other explanations']];
    return parts.filter(([count]) => count).map(([count, one, more]) => count + ' ' + (count > 1 ? more : one)).join(' · ');
  }

  function chainGraph(chain, onSelect) {
    // The chain as a graph (3.7, review of the team's 3.6.1 reports, point 6): the selected file at the top, each file it came
    // from below it and where the chain ends at the bottom; each step an edge in the colour of its label, with what weighs on it.
    // Selecting a node or an edge (click, or Enter on the keyboard) opens the card of that step. Drawn here: nothing is loaded.
    const steps = chain || [];
    if (!steps.length) return null;
    const end = chainEnd(steps[steps.length - 1]);
    const names = steps.map((hop) => (hop.node || [])[0] || '?').concat([end[1]]);
    const top = 14, gap = 92, boxHeight = 32, left = 16, boxWidth = 380;
    const height = top * 2 + (names.length - 1) * gap + boxHeight;
    const graph = svg('svg', { class: 'chain-graph', viewBox: '0 0 760 ' + height, width: '100%', role: 'group', 'aria-label': 'Provenance graph' });
    // One arrowhead per colour, so that each arrow ends in the colour of its label.
    const colours = Object.entries(LABEL_COLOURS).concat([['other', '#6b7685']]);
    graph.append(svg('defs', null, ...colours.map(([name, colour], position) => svg('marker', { id: 'graph-arrow-' + position, viewBox: '0 0 10 10', refX: 9, refY: 5,
      markerWidth: 7, markerHeight: 7, orient: 'auto-start-reverse' }, svg('path', { d: 'M 0 0 L 10 5 L 0 10 z', fill: colour })))));
    const arrowOf = (label) => 'url(#graph-arrow-' + Math.max(0, colours.findIndex(([name]) => name === label) === -1 ? colours.length - 1 : colours.findIndex(([name]) => name === label)) + ')';
    const select = (index) => (event) => { if (!event.key || event.key === 'Enter' || event.key === ' ') { event.preventDefault(); onSelect(index); } };
    steps.forEach((hop, index) => {
      const y1 = top + index * gap + boxHeight, y2 = top + (index + 1) * gap;
      const colour = LABEL_COLOURS[hop.label] || '#6b7685';
      const label = 'Step ' + index + ' - ' + hopTitle(hop) + (hop.label ? ' (' + hop.label + ')' : '');
      const edge = svg('g', { class: 'edge', 'data-step': index, tabindex: 0, role: 'button', 'aria-label': label },
        // The whole space between the two nodes answers a click, not only the line and the words.
        svg('rect', { class: 'hit', x: left + 24, y: y1 + 1, width: 720 - left - 24, height: y2 - y1 - 2, fill: 'transparent' }),
        svg('line', { x1: left + 40, y1: y2, x2: left + 40, y2: y1 + 2, stroke: colour, 'stroke-width': 3, 'marker-end': arrowOf(hop.label) }),
        svg('text', { x: left + 56, y: y1 + 26, class: 'edge-label', fill: colour }, label),
        weighs(hop) ? svg('text', { x: left + 56, y: y1 + 44, class: 'edge-note' }, weighs(hop)) : null);
      edge.addEventListener('click', select(index));
      edge.addEventListener('keydown', select(index));
      graph.append(edge);
    });
    names.forEach((name, index) => {
      const y = top + index * gap, last = index === names.length - 1;
      const step = Math.min(index, steps.length - 1);
      const node = svg('g', { class: 'node' + (last ? ' end' : ''), 'data-step': step, tabindex: 0, role: 'button', 'aria-label': String(name) },
        svg('title', null, String(name)),
        svg('rect', { x: left, y: y, width: boxWidth, height: boxHeight, rx: 6, ry: 6 }),
        svg('text', { x: left + 12, y: y + 21 }, last ? (end[0].length > 58 ? end[0].slice(0, 55) + '...' : end[0]) : (index === 0 ? 'Selected: ' : '') + shortName(name)));
      node.addEventListener('click', select(step));
      node.addEventListener('keydown', select(step));
      graph.append(node);
    });
    return h('div', { class: 'graph' }, graph, h('p', { class: 'small', text: 'Each arrow is a step, in the colour of its label and pointing from where the file came from to the file. Select a file or a step to open its card below.' }));
  }

  function focusHop(index) {
    // Bring the card of one step into view, mark it and open its lists (the graph's selection).
    // Any card marked before is unmarked first.
    const body = $('tab-body');
    body.querySelectorAll('.hop.focus').forEach((card) => card.classList.remove('focus'));
    const card = body.querySelector('#hop-card-' + index);
    if (!card) return;
    card.classList.add('focus');
    card.querySelectorAll('details').forEach((item) => { item.open = true; });
    card.scrollIntoView({ block: 'start' });
  }

  function sourceNumbers(origin) {
    // S1, S2 ... in order of first use - the timeline first, then the list of sources - as reporting.source_numbers numbers
    // them, so that the front end and the reports name a record alike (3.7).
    const numbers = {};
    for (const line of origin.timeline || []) { const id = (line.source_ref || {}).id; if (id && !(id in numbers)) numbers[id] = 'S' + (Object.keys(numbers).length + 1); }
    for (const id of Object.keys(origin.sources || {})) if (!(id in numbers)) numbers[id] = 'S' + (Object.keys(numbers).length + 1);
    return numbers;
  }

  function sourceButtons(hop, numbers) {
    // The source records a step cites, each a button that opens its locator in the Sources tab (3.7, review of the
    // team's 3.6.1 reports, point 6: clickable records). Null when the step cites none.
    const refs = hop.evidence_refs || [];
    if (!refs.length) return null;
    return h('div', { class: 'small refs' }, 'Evidence: ', ...refs.map((id) => h('button', { type: 'button', class: 'ref', title: id, text: numbers[id] || id,
      onclick: () => { S.focus = '[data-source="' + CSS.escape(id) + '"]'; setTab('sources'); } })));
  }

  function hopTitle(hop) {
    // The title of a step card. A file saved from a web page of e-mail is not called an attachment: the step leaves that open
    // (final check of the 3.6.1 changes: every e-mail step card was titled "E-mail attachment").
    if (hop.kind === 'email' && (hop.saved_from_pages || []).length) return 'Saved from an e-mail web page';
    return HOP_TITLES[hop.kind] || hop.kind;
  }

  function programTable(hop) {
    const listed = hop.candidates || [];
    const near = listed.filter((cand) => cand.relation_kind !== 'running' || (cand.ties_to_the_file || []).length);
    const rest = listed.filter((cand) => !near.includes(cand));
    const rows = (group) => group.map((cand) => [h('span', { class: 'mono', text: cand.image }),
      cand.identity && cand.identity.statement ? cand.identity.statement
        : (cand.process_id !== null && cand.process_id !== undefined && cand.process_id !== '' ? 'process id ' + cand.process_id : 'not recorded') + (cand.process_guid ? ', ' + cand.process_guid : ''),
      cand.relation, (cand.recorded_by || []).join(', '),
      h('span', null, (cand.ties_to_the_file || []).join('; ') || 'none', (cand.unverified_ties || []).map((doubt) => h('div', { class: 'small', text: 'Not counted as a tie: ' + doubt })))]);
    const headers = ['Program', 'Process', 'Relation in time', 'Recorded by', 'Tie to the file'];
    const out = [];
    if (near.length) out.push(table(headers, rows(near)));
    if (rest.length) out.push(h('details', null, h('summary', { text: rest.length + ' further program(s) were possibly running (context only, not a lead)' }), table(headers, rows(rest))));
    const hidden = (hop.candidate_count || listed.length) - listed.length;
    if (hidden > 0) out.push(h('p', { class: 'small', text: hidden + ' more program(s) are listed in the JSON report.' }));
    return out;
  }

  function hopCard(hop, index, numbers) {
    const where = hop.volume ? (hop.volume.drive_letter ? hop.volume.drive_letter + ':' : 'volume at byte ' + hop.volume.offset) : '';
    const name = (hop.node || [])[0] || '';
    const card = h('div', { class: 'hop ' + labelClass(hop.label), id: 'hop-card-' + index },
      h('div', { class: 'head' }, h('span', { class: 'step', text: 'Step ' + index + ' - ' + hopTitle(hop) }), hop.label ? chip(hop.label) : null),
      h('div', { class: 'file', text: (where ? where + ' ' : '') + name }),
      hop.relationship ? h('div', { class: 'relation', text: hop.relationship }) : null,
      hop.statement ? h('p', { text: hop.statement }) : null,
      hop.reason ? h('p', { text: hop.reason }) : null);
    const message = ((hop.messages || [])[0]) || {};
    card.append(facts([
      ['URL', hop.source_urls], ['Browser', hop.browsers], ['Archive', hop.extracted_from || hop.archive_path_at_extraction],
      ['Member', hop.member ? hop.member + (hop.member_index !== undefined && hop.member_index !== null ? ' (entry ' + hop.member_index + ' of the archive\'s directory, counted from 0)' : '') : null],
      ['Extractor', hop.extractor], ['Extracted (UTC)', hop.extraction_time_utc], ['Archive found by', hop.archive_found_by], ['Chosen because', hop.selected_because],
      ['Copied from (inferred)', hop.copied_from ? hop.copied_from + (hop.source_allocated === false ? ' (deleted record)' : '') : null],
      ['Source now at', hop.copied_from_now],
      ['Source created (UTC)', hop.source_created_utc], ['Source content written, later than its creation (UTC)', hop.source_content_written_utc],
      ['Last-write time of both (UTC)', hop.kind === 'copy' ? hop.modified_utc : null],
      [hop.kind === 'copy' || hop.overwrite || hop.creation_unconfirmed ? 'Written by process' : 'Created by process', hop.creator_image], ['Command line', hop.kind === 'association' ? null : hop.command_line], ['Parent process', hop.parent_image],
      ['Mail client', hop.clients], ['How', hop.how], ['Stored message', message.subject ? 'from ' + (message.from || message.sender_smtp || '?') + '; subject “' + message.subject + '”' : null],
      ['File created (UTC)', hop.creation_time_utc ? hop.creation_time_utc + ' - ' + (hop.creation_basis || '') : null],
      ['Programs looked for', hop.window_seconds ? 'up to ' + hop.window_seconds + ' s before that time' : null],
      [hop.association_basis === 'time only' ? 'Listed as potentially related because' : 'Singled out because', hop.chosen_because],
      ['How that process is known', hop.associated_run && hop.associated_run.identity ? hop.associated_run.identity.statement : null],
      ['Why this label', hop.label_basis], ['Earlier paths', hop.historical_paths && hop.historical_paths.length > 1 ? hop.historical_paths.join(' | ') : null],
      ['SHA-256', hop.sha256], ['Content', hop.content_note], ['MFT reference', hop.mft_reference ? hop.mft_reference + (hop.record_allocated === false ? ' (deleted record)' : '') : null]]));
    if (hop.kind === 'association') card.append(...programTable(hop));
    const refs = sourceButtons(hop, numbers || {});
    if (refs) card.append(refs);
    // 3.6: what each part of the step rests on, with its own label (a write recorded by Sysmon, a copy inferred ...).
    if ((hop.claims || []).length) card.append(h('div', { class: 'claims' }, h('div', { class: 'small', text: 'What this step claims, part by part:' }),
      bullet(hop.claims.map((claim) => h('span', null, chip(claim.label), ' ' + claim.claim + ' ', h('span', { class: 'small', text: '(' + claim.basis + ')' }))))));
    // 3.7: conflicts and anomalies apart (an anomaly says what it bears on), and the hashes whose meaning is not established
    // in a list of their own, open like the conflicts (review of the team's 3.6.1 reports, points B and C).
    const contradictions = hop.contradictions || [];
    const conflicts = contradictions.filter((item) => typeof item === 'string' || item.kind === 'conflict');
    const anomalies = contradictions.filter((item) => typeof item !== 'string' && item.kind !== 'conflict')
      .map((item) => (item.text || '') + ' [bears on: ' + (item.bears_on || 'not recorded') + (item.decides_label ? '; decides the label' : '') + ']');
    const lists = [['Contradicting evidence', conflicts, true], ['Not established (counted neither for nor against this step)', hop.not_established, true],
      ['Anomalies', anomalies, false], ['Other explanations', hop.alternatives, false], ['Evidence that was not available', hop.missing_evidence, false],
      ['Notes', hop.notes, false]];
    for (const [title, items, open] of lists) {
      const texts = (items || []).map((item) => typeof item === 'string' ? item : (item.statement || item.text || item.reason || JSON.stringify(item)));
      if (texts.length) card.append(h('details', { open: open }, h('summary', { text: title + ' (' + texts.length + ')' }), bullet(texts)));
    }
    return card;
  }

  function stepLine(item) {
    // An alternative with the step and file it belongs to (3.7, as findings.step_line): a line of no step (a lead) as it is.
    if (typeof item === 'string') return item;
    return item.step === null || item.step === undefined ? (item.statement || '') : 'step ' + item.step + ' (' + item.file + '): ' + item.statement;
  }

  function gapLine(item) {
    // A gap with the steps it bears on (3.7, as findings.gap_line); a report before 3.7 names the first step only.
    if (typeof item === 'string') return item;
    const steps = item.steps || (item.step === null || item.step === undefined ? [] : [item.step]);
    return steps.length ? item.statement + ' (step' + (steps.length > 1 ? 's ' : ' ') + steps.join(', ') + ')' : (item.statement || '');
  }

  function overviewBlocks(finding) {
    // Under a verdict: the step that decides the label and why, and every step with its own label (3.6.1) - as in the reports.
    const steps = (((finding || {}).inference || {}).steps || []).filter((step) => step.kind !== 'stop');
    const confidence = (finding || {}).confidence || {};
    const counted = confidence.counted_steps;
    const byNumber = {};
    steps.forEach((step) => { byNumber[step.step] = step; });
    const conflicts = {};
    ((finding || {}).contradicting_evidence || []).forEach((item) => {
      if (item && item.kind === 'conflict') (conflicts[item.step] = conflicts[item.step] || []).push(item.statement);
    });
    const out = [];
    // The steps that decide are those the finding names (findings.weakest_steps prefers a step that counts for the label).
    (confidence.decided_by_steps || []).filter((number) => byNumber[number]).forEach((number) => {
      const step = byNumber[number];
      const listed = conflicts[number] || [];
      const shown = listed.length ? ': ' + listed.slice(0, 3).join('; ') + (listed.length > 3 ? ' (and ' + (listed.length - 3) + ' more)' : '') : '';
      out.push(h('p', { class: 'small' }, h('strong', { text: 'The label is decided by step ' + step.step }), ' (' + step.statement + '): ' + (step.reason_for_label || step.label || '') + shown));
    });
    if (!out.length && (confidence.reasons || []).length) out.push(h('p', { class: 'small', text: 'The label is not that of a step: ' + confidence.reasons.join('; ') }));
    else if (out.length && confidence.label_reason) out.push(h('p', { class: 'small', text: "The chain's label is also limited by this: " + confidence.label_reason }));
    if (steps.length > 1) out.push(table(['Step', 'What it states', 'Label'], steps.map((step) => [String(step.step), step.statement,
      h('span', null, chip(step.label), (!counted || counted.indexOf(step.step) >= 0) ? '' : ' not counted for the label')])));
    return out;
  }

  function findingBlocks(finding) {
    if (!finding) return [];
    const out = [h('h3', { text: 'Finding (observations apart from inference)' })];
    const inference = finding.inference || {}, limits = finding.limitations || {}, confidence = finding.confidence || {};
    out.push(h('details', { open: true }, h('summary', { text: '1. Observations (' + (finding.observations || []).length + ' recorded facts)' }),
      table(['#', 'Time (UTC)', 'What the record states', 'Recorded in', 'Source id'], (finding.observations || []).map((item) => [item.number, item.time_utc || '', item.statement, item.recorded_in || '', h('span', { class: 'mono', text: item.source_id || '' })]), ['nowrap', 'nowrap'])));
    out.push(h('details', { open: true }, h('summary', { text: '2. Inference' }), h('p', null, h('strong', { text: inference.conclusion || '' })), h('p', { text: inference.in_words || '' }),
      bullet((inference.steps || []).map((step) => h('span', null, 'Step ' + step.step + ': ' + step.statement + ' ', chip(step.label), h('div', { class: 'small', text: step.reason_for_label || '' })))),
      inference.lead ? h('p', { text: typeof inference.lead === 'string' ? inference.lead : (inference.lead.statement || JSON.stringify(inference.lead)) }) : null));
    out.push(h('details', null, h('summary', { text: '3. Supporting evidence' }), bullet((finding.supporting_evidence || []).map((item) =>
      'Step ' + item.step + ' (' + item.file + '): ' + (item.kinds_of_evidence || []).join(', ') + ' - ' + (item.source_ids || []).length + ' source record(s)'), 'None.')));
    // 3.7: a report of 3.6.1 or earlier holds its anomalies among the contradicting evidence; they are shown as anomalies.
    const listed = finding.contradicting_evidence || [];
    const against = listed.filter((item) => typeof item === 'string' || item.kind !== 'anomaly');
    const odd = (finding.anomalies || []).concat(listed.filter((item) => typeof item !== 'string' && item.kind === 'anomaly'));
    const unresolved = limits.not_established || [];
    out.push(h('details', { open: against.length > 0 }, h('summary', { text: '4. Contradicting evidence (' + against.length + ')' }),
      bullet(against.map((item) => typeof item === 'string' ? item : 'Step ' + item.step + ' (' + (item.file || '') + '): ' + (item.statement || JSON.stringify(item)))),
      h('p', { class: 'small', text: against.length ? 'A conflict is two records that disagree about the fact a step states; it makes the step indeterminate.' : (finding.contradicting_evidence_note || '') })));
    out.push(h('details', { open: odd.length > 0 }, h('summary', { text: '5. Anomalies (' + odd.length + ')' }),
      bullet(odd.map((item) => 'Step ' + item.step + ' (' + (item.file || '') + '; bears on: ' + (item.bears_on || 'not recorded') + (item.decides_label ? '; decides the label' : '') + '): ' + (item.statement || ''))),
      h('p', { class: 'small', text: odd.length ? 'An anomaly is something unexpected beside a step, listed with what it bears on; it does not change a label, except a change of the system clock across the times an association weighs, which leaves it indeterminate.' : (finding.anomalies_note || '') })));
    out.push(h('details', { open: (finding.alternative_explanations || []).length > 0 }, h('summary', { text: '6. Alternative explanations (' + (finding.alternative_explanations || []).length + ')' }),
      bullet((finding.alternative_explanations || []).map(stepLine)), h('p', { class: 'small', text: finding.alternative_explanations_note || '' })));
    out.push(h('details', { open: (limits.evidence_not_available || []).length > 0 || unresolved.length > 0 }, h('summary', { text: '7. Limitations' }),
      limits.evidence_integrity ? h('div', { class: 'banner', text: limits.evidence_integrity }) : null,
      h('h4', { text: 'Evidence that was not available' }), bullet((limits.evidence_not_available || []).map(gapLine), 'Every source this finding rests on was read.'),
      h('h4', { text: 'What the evidence used cannot show' }), bullet(limits.what_the_evidence_used_cannot_show || [], 'Nothing listed.'),
      unresolved.length ? h('h4', { text: 'Not established (counted neither for nor against the conclusion)' }) : null,
      unresolved.length ? bullet(unresolved.map((item) => 'Step ' + item.step + ' (' + (item.file || '') + '): ' + (item.statement || ''))) : null));
    out.push(h('details', { open: true }, h('summary', { text: '8. Confidence' }), h('p', null, chip(confidence.label || ''), ' ' + (confidence.reasons || []).join(' ')), h('p', { class: 'small', text: confidence.rule || '' })));
    return out;
  }

  function renderOrigin() {
    const current = currentReport('origin');
    if (current.out) return current.out;
    const report = current.report;
    const out = current.head.concat(statusBanners(report));
    const origins = originsOf(report);
    const status = report.run_status || {};
    if (!origins.length) {
      out.push(h('div', { class: 'card' }, h('div', { class: 'verdict', text: status.state === 'stopped' ? 'Not analysed: the evidence failed integrity verification.' : 'No record of the selected file was found.' }),
        h('p', { text: 'Selected: ' + report.target })));
      const matched = (report.volumes || []).flatMap((volume) => ((volume.candidate_selection || {}).candidates || []).map((cand) => 'volume at byte ' + volume.offset + ': MFT ' + cand.mft_reference + ' ' + (cand.paths || [])[0] + (cand.not_analysed_because ? ' - not analysed: ' + cand.not_analysed_because : '')));
      if (matched.length) out.push(h('h3', { text: 'Matching records' }), bullet(matched));
      return out;
    }
    let index = Math.min(S.candidate[current.key] || 0, origins.length - 1);
    if (origins.length > 1) {
      out.push(h('div', { class: 'banner info', text: origins.length + ' records match the selected name' + (origins.some((item) => item.origin.primary) ? '; one is singled out.' : '; none is singled out - each has its own result and none is “the” answer.') }));
      out.push(table(['', 'Record', 'Path', 'Result', 'Label'], origins.map((item, position) => [
        h('button', { type: 'button', class: position === index ? 'primary' : null, text: position === index ? 'Shown' : 'Show', onclick: () => { S.candidate[current.key] = position; renderBody(); } }),
        'MFT ' + item.origin.candidate_mft_reference + (item.origin.record_allocated === false ? ' (deleted)' : '') + (item.origin.primary ? ' - singled out' : ''),
        (((item.volume.identity || {}).drive_letter) ? item.volume.identity.drive_letter + ':' : '[byte ' + item.volume.offset + '] ') + ((item.origin.candidate_paths || [])[0] || ''), item.origin.verdict, chip(item.origin.label)])));
    }
    const chosen = origins[index], origin = chosen.origin;
    const selection = chosen.volume.candidate_selection || {};
    out.push(h('div', { class: 'card' }, h('div', { class: 'verdict' }, origin.verdict + ' ', chip(origin.label)), ...overviewBlocks(origin.finding), h('p', { text: origin.narrative || '' }),
      origin.lead ? h('p', { text: typeof origin.lead === 'string' ? origin.lead : (origin.lead.statement || '') }) : null,
      facts([['Selected file', (origin.candidate_paths || []).join(' | ')], ['MFT reference', origin.candidate_mft_reference + (origin.record_allocated === false ? ' (deleted record)' : '')],
        ['Why this record', origin.primary ? selection.reason : (origins.length > 1 ? 'one of ' + origins.length + ' matching records; none is preferred' : selection.reason)],
        ['Analyst selection', (selection.analyst_selection || []).join(', ')]])));
    out.push(h('h3', { text: 'Provenance chain (the selected file first, then where each step leads)' }));
    const graph = chainGraph(origin.chain || [], focusHop);
    if (graph) out.push(graph);
    const numbers = sourceNumbers(origin);
    const chain = h('div', { class: 'chain' });
    (origin.chain || []).forEach((hop, position) => {
      if (position) chain.append(h('div', { class: 'arrow', text: 'which in turn' }));
      chain.append(hopCard(hop, position, numbers));
    });
    out.push(chain);
    out.push(...findingBlocks(origin.finding));
    const gaps = chosen.volume.evidence_gaps || [];
    out.push(h('h3', { text: 'Evidence sources not read, or read only in part' }), bullet(gaps, 'Every evidence source the tool looks for on this volume was read.'),
      h('p', { class: 'small', text: 'Nothing is concluded from the lack of records in such a source; of a source read in part, what was read is used (3.7).' }));
    const warnings = chosen.volume.warnings || [];
    if (warnings.length) out.push(h('details', null, h('summary', { text: 'Notes and parsing problems (' + warnings.length + ')' }), bullet(warnings)));
    out.push(h('p', { class: 'small', text: 'Findings SHA-256 ' + report.findings_sha256 + ' - two runs over the same evidence with the same options state the same value.' }));
    return out;
  }

  function chosenOrigin(current) {
    const origins = originsOf(current.report);
    return origins.length ? origins[Math.min(S.candidate[current.key] || 0, origins.length - 1)].origin : null;
  }

  function renderTimeline() {
    const current = currentReport('timeline');
    if (current.out) return current.out;
    const origin = chosenOrigin(current);
    if (!origin) return current.head.concat(h('p', { text: 'No record was analysed, so there is no timeline.' }));
    const filter = h('input', { type: 'search', placeholder: 'Filter the events…' });
    const rows = (origin.timeline || []).map((event) => [event.time_utc || '', event.event, event.source || '', event.flag || '', h('span', { class: 'mono', text: (event.source_ref || {}).id || '' })]);
    const holder = h('div', null, table(['Time (UTC)', 'Event', 'Recorded in', 'Note', 'Source id'], rows, ['nowrap', null, 'nowrap']));
    filter.addEventListener('input', () => {
      const wanted = filter.value.toLowerCase();
      for (const row of holder.querySelectorAll('tbody tr')) row.hidden = wanted && !row.textContent.toLowerCase().includes(wanted);
    });
    return current.head.concat(h('div', { class: 'viewer-bar' }, h('strong', { text: rows.length + ' events of ' + ((origin.candidate_paths || [])[0] || '') }), filter,
      h('span', { class: 'small', text: 'Every line cites the record it was read from. The same timeline is in timeline.csv of the case folder.' })), holder);
  }

  function renderSources() {
    const current = currentReport('source records');
    if (current.out) return current.out;
    const origin = chosenOrigin(current);
    if (!origin) return current.head.concat(h('p', { text: 'No record was analysed, so no source is cited.' }));
    const skip = new Set(['id', 'native_id', 'artifact', 'volume_offset']);
    const numbers = sourceNumbers(origin);
    // 3.7: each record numbered as the reports number it, with every field of its locator (nested ones too, under "all fields
    // of its locator"): what another tool needs to find the record again. What a step read from it is on the step's card.
    const rows = Object.values(origin.sources || {}).map((source) => [h('span', { class: 'mono', text: (numbers[source.id] || '') + ' ' + source.id }), source.artifact || '',
      source.volume_offset === undefined ? (source.evidence_item || '') : 'byte ' + source.volume_offset,
      h('span', { class: 'small' }, Object.entries(source).filter(([key, value]) => !skip.has(key) && value !== null && typeof value !== 'object').map(([key, value]) => key + ' = ' + value).join('; '),
        h('details', null, h('summary', { text: 'all fields of its locator' }), h('pre', { class: 'mono', text: JSON.stringify(source, null, 1) })))]);
    const listed = table(['Source', 'Artifact', 'Where', 'Details'], rows);
    Object.values(origin.sources || {}).forEach((source, position) => {
      const row = listed.querySelectorAll('tr')[position + 1];
      if (row) row.dataset.source = source.id;
    });
    return current.head.concat(h('p', { text: rows.length + ' source record(s) are cited by this result, numbered as the reports number them. An id names the volume (or the supplied file), the artifact and the record, so that the record can be found again with another tool.' }),
      listed);
  }

  function renderReport() {
    const run = runById(S.runId);
    if (!run) return noRun('report');
    if (run.kind === 'batch' && run.state === 'finished') return renderBatchReport(run);
    if (run.kind !== 'trace' || run.state !== 'finished') return [runHeader(run), h('p', { text: 'This run has no HTML report.' })];
    const kase = theCase();
    const base = '/api/run/' + run.id + '/file/';
    const files = [['report.html', 'HTML report'], ['report.json', 'JSON report'], ['timeline.csv', 'Timeline (CSV)'], ['timeline.jsonl', 'Timeline (JSONL)'], ['outputs.json', 'Output manifest (sizes and SHA-256)'], ['console.txt', 'Console output']];
    return reportPage(run, base, files, '/api/run/' + run.id + '/redact', run.folder_name, [runHeader(run)],
      h('p', null, 'The files of this run are in ', h('span', { class: 'mono', text: kase.folder + (kase.folder.includes('\\') ? '\\runs\\' : '/runs/') + run.folder_name }), '. Save a copy: ',
        files.map(([name, text], index) => [index ? ' | ' : '', h('a', { href: base + name + '?download=1', text: text, download: run.folder_name + '_' + name })])));
  }
  /* The files of a batch run (3.7): of the batch as a whole while no file is chosen, else those of the file chosen. */
  function renderBatchReport(run) {
    const base = '/api/run/' + run.id + '/file/';
    const whole = [['batch.json', 'List of the files with their results (batch.json)'], ['timeline_all.csv', 'Timeline of all files (CSV)'], ['targets.txt', 'Files asked for'], ['console.txt', 'Console output'], ['command.json', 'Command line']];
    const saveWhole = h('p', null, 'Files of the batch: ', whole.map(([name, text], index) => [index ? ' | ' : '', h('a', { href: base + name + '?download=1', text: text, download: run.folder_name + '_' + name })]));
    const current = currentReport('report');
    if (current.out) return current.out.concat(saveWhole);
    const own = '/api/run/' + run.id + '/batchfile/' + current.position + '/';
    const files = [['report.html', 'HTML report'], ['report.json', 'JSON report'], ['timeline.csv', 'Timeline (CSV)'], ['timeline.jsonl', 'Timeline (JSONL)'], ['outputs.json', 'Output manifest (sizes and SHA-256)']];
    const prefix = run.folder_name + '_' + String(current.position).padStart(3, '0');
    return reportPage(run, own, files, '/api/run/' + run.id + '/redact/' + current.position, prefix, current.head,
      h('p', null, 'Save a copy of the files of this file of the batch: ', files.map(([name, text], index) => [index ? ' | ' : '', h('a', { href: own + name + '?download=1', text: text, download: prefix + '_' + name })])), saveWhole);
  }
  /* The Report tab of one result: where its files are, the redacted copy for a demonstration, and the HTML report itself. */
  function reportPage(run, base, files, redactPath, prefix, head, ...where) {
    const frame = h('iframe', { class: 'report', title: 'HTML report of this run' });
    frame.setAttribute('sandbox', '');
    frame.src = base + 'report.html';
    // 3.7: a redacted copy for a demonstration (core.redact), made on request and saved beside the record.
    const redacted = [['redacted_report.html', 'Redacted HTML report'], ['redacted_report.json', 'Redacted JSON report'], ['redacted_timeline.csv', 'Redacted timeline (CSV)']];
    // 3.7 (second check of the export, SK1, and the checks of that change): a name that is also a common word ('User',
    // 'admin', a word of the tool's sentences or of Windows' own names) or short ('Al') is replaced where it was found, after
    // its computer and, an account, in the fields of a mail only; the field 'also replace' asks for names to be replaced
    // wherever they stand. Third check, F6: the button and the field stay after a copy is made, and a copy made again
    // replaces the earlier one - the advice to make it again under 'also replace' could not be followed.
    const alsoField = h('input', { type: 'text', class: 'redact-also', size: 28, placeholder: 'also replace: names, comma-separated' });
    const redactNote = h('span', null);
    const redactButton = h('button', { type: 'button', class: 'redact', text: 'Make a redacted copy for a demonstration',
      onclick: async () => {
        try {
          const also = alsoField.value.split(/[,;\n]/).map((value) => value.trim()).filter(Boolean);
          const made = await api(redactPath, { also: also });
          const block = made.redaction || {};
          redactButton.textContent = 'Make the redacted copy again (it replaces this one)';
          fill(redactNote, ' Redacted copy written - not the evidence record (replaced: ' + Object.entries(block.replaced || {}).map(([kind, count]) => count + ' ' + kind).join(', ') + '). ',
            block.kept_as_words ? block.kept_as_words + ' name(s) that are also common words or short were replaced only where they were found and still stand elsewhere in it as a word - perhaps in a file name or a path of the person: read it before you show it, or make the copy again with them under "also replace". ' : '', 'Save it: ',
            redacted.map(([name, text], index) => [index ? ' | ' : '', h('a', { href: base + name + '?download=1', text: text, download: prefix + '_' + name })]));
        } catch (error) { fail(error); }
      } });
    const redactLine = h('p', { class: 'small' }, redactButton, ' ', alsoField,
      ' - account, computer and case names, e-mail addresses, SIDs, Outlook ids and the values of web-address parameters are replaced by placeholders, in the forms the tool recognises (as written and percent-encoded); a name that is also a common word (User, admin, a word of the tool\'s sentences or of Windows\' own names) or shorter than three characters only where it was found, after its computer and, an account, in the fields of a mail and the texts that repeat them, unless it is given under "also replace". Hashes, record numbers and times are kept. Read the copy before you show it. The original report stays the record.', redactNote);
    return [head, ...where, redactLine,
      h('p', { class: 'small', text: 'Below is the self-contained HTML report the tool wrote (no scripts, no outside resources). It says the same as the other views; it is the form to print or to archive with the case.' }), frame];
  }

  function renderLog() {
    const run = runById(S.runId);
    if (!run) return noRun('run log');
    const lines = S.consoleLines[run.id] || [];
    if (!S.consoleDone[run.id] && !active(run) && !S.consoleAsked[run.id]) {
      // A run that has ended and whose output is not complete here (an earlier run, or one that ended while
      // another was shown): asked for once; the answer is shown when it is there.
      S.consoleAsked[run.id] = true;
      followConsole(run.id).then(() => { S.consoleAsked[run.id] = false; });
    }
    const quote = (part) => /[\s"]/.test(part) ? '"' + part.replace(/"/g, '\\"') + '"' : part;
    return [runHeader(run),
      run.command ? h('details', null, h('summary', { text: 'Command line of this run (it can be repeated in a terminal)' }), h('pre', { class: 'text', text: run.command.map(quote).join(' ') })) : null,
      active(run) ? h('p', null, h('button', { type: 'button', text: 'Cancel this run', onclick: async () => { try { await api('/api/run/' + run.id + '/cancel', {}); await refresh(); } catch (problem) { fail(problem); } } })) : null,
      h('pre', { class: 'console', text: lines.length ? lines.join('\n') : (active(run) ? 'Waiting for the tool…' : 'No console output is kept in memory for this run; see console.txt in its folder (tab “Report”).') })];
  }

  function renderBody() {
    const body = $('tab-body');
    const shown = S.tab + '|' + S.runId + '|' + (S.batchItem[S.runId] || '') + '|' + rowKey(S.selected);
    const scroll = body.scrollTop, same = body.dataset.shown === shown;
    let content;
    if (S.tab === 'overview') content = renderOverview();
    else if (S.tab === 'meta') content = renderMeta();
    else if (S.tab === 'hex' || S.tab === 'text') content = renderViewer(S.tab);
    else if (S.tab === 'origin') content = renderOrigin();
    else if (S.tab === 'timeline') content = renderTimeline();
    else if (S.tab === 'sources') content = renderSources();
    else if (S.tab === 'report') content = renderReport();
    else content = renderLog();
    fill(body, content);
    body.dataset.shown = shown;
    if (S.tab === 'log') body.scrollTop = body.scrollHeight; else if (same) body.scrollTop = scroll; else body.scrollTop = 0;
    if (S.focus) {
      // 3.7: a source record chosen from a step card is brought into view and marked.
      const target = body.querySelector(S.focus);
      if (target) { target.classList.add('focus'); target.scrollIntoView({ block: 'center' }); }
      S.focus = null;
    }
  }

  // ------------------------------------------------------------------------------------------ refresh and polling
  function renderInstallation() {
    // What this installation cannot load, on every screen (3.5): a run whose event-log reader did not load once read
    // none of the logs of an image, and the page said so only among other sources that were not read in full.
    // The title says that evidence will be left unread only for a problem that leaves it unread (review of 3.5).
    const box = $('installation');
    const report = S.app && S.app.installation;
    clear(box);
    const problems = (report && report.problems) || [], notes = (report && report.warnings) || [];
    box.hidden = !(problems.length || notes.length);
    if (box.hidden) return;
    const title = report.unread ? 'Installation problem - evidence will be left unread until it is repaired' : problems.length ? 'Installation problem' : 'Installation note';
    box.appendChild(h('div', { class: 'title', text: title + ' (Python: ' + report.python + ')' }));
    for (const problem of problems) box.appendChild(h('div', { text: problem }));
    for (const note of notes) box.appendChild(h('div', { text: 'To know: ' + note }));
  }
  function renderAll() { renderInstallation(); renderBar(); renderTree(); renderCrumbs(); renderListing(); renderRuns(); renderTabs(); renderBody(); }
  function resetView() {
    S.volume = null; S.folder = null; S.folderSequence = null; S.path = []; S.entries = []; S.selected = null; S.entryInfo = null; S.tree = {}; S.reports = {}; S.candidate = {};
    S.batch = {}; S.batchItem = {};
    S.consoleLines = {}; S.consoleAsked = {}; S.consolePos = {}; S.consoleDone = {}; S.known = {}; S.runId = null; S.tab = 'overview'; S.filter = '';
  }

  async function followConsole(id) {
    // New console lines of a run, from the position reached so far. The server says with them whether the
    // run had ended BEFORE it read them (console_complete): only then are they the last ones. Asking stops
    // there and not when the run is merely seen to have ended - a run that ends between two questions has
    // printed its report and its run status since the last one, and the run log would end without them.
    try {
      const detail = await api('/api/run/' + id + '?console_from=' + (S.consolePos[id] || 0));
      const lines = S.consoleLines[id] || (S.consoleLines[id] = []);
      if (detail.console_dropped) lines.push('[... ' + detail.console_dropped + ' earlier line(s) are no longer held in memory; the whole output is in console.txt of this run (tab “Report”) ...]');
      for (const line of detail.console || []) lines.push(line);
      S.consolePos[id] = detail.console_next || 0;
      if (detail.console_complete) S.consoleDone[id] = true;
      if (S.tab === 'log' && S.runId === id && ((detail.console || []).length || detail.console_dropped)) renderBody();
    } catch (problem) { /* asked again at the next refresh */ }
  }

  async function refresh() {
    const before = JSON.stringify(((theCase() || {}).runs || []).map((run) => [run.id, run.state])) + JSON.stringify(((theCase() || {}).volumes || []).map((volume) => volume.drive_letter));
    S.app = await api('/api/state');
    const kase = theCase();
    const run = runById(S.runId);
    if (run && !S.consoleDone[run.id]) await followConsole(run.id);
    const after = JSON.stringify(((kase || {}).runs || []).map((item) => [item.id, item.state])) + JSON.stringify(((kase || {}).volumes || []).map((volume) => volume.drive_letter));
    if (before !== after) {
      if (run && run.state === 'finished' && (run.kind === 'trace' || run.kind === 'batch') && S.tab === 'log') { S.tab = 'origin'; await ensureReport(run.id); }
      renderAll();
    }
    const working = ((kase || {}).runs || []).filter(active);
    setStatus(working.length ? (working[0].state === 'running' ? 'Running: ' + (working[0].kind === 'overview' ? 'describing the case' : working[0].label) : 'Waiting to run') + (working.length > 1 ? ' (+' + (working.length - 1) + ' waiting)' : '') : (kase ? 'Ready' : 'No evidence open'), working.length > 0);
    return working.length > 0;
  }

  function schedule() {
    if (S.timer) return;
    S.timer = window.setInterval(async () => {
      if (S.busy) return;
      S.busy = true;
      try { const more = await refresh(); if (!more) { window.clearInterval(S.timer); S.timer = null; } } catch (problem) { setStatus('The front end does not answer: ' + problem.message); } finally { S.busy = false; }
    }, 700);
  }

  // ------------------------------------------------------------------------------------------ splitters
  function splitter(bar, first, horizontal) {
    bar.addEventListener('mousedown', (down) => {
      down.preventDefault();
      const start = horizontal ? down.clientY : down.clientX;
      const initial = horizontal ? first.getBoundingClientRect().height : first.getBoundingClientRect().width;
      const move = (event) => {
        const value = Math.max(80, initial + (horizontal ? event.clientY : event.clientX) - start);
        first.style.flex = '0 0 ' + value + 'px';
      };
      const up = () => { document.removeEventListener('mousemove', move); document.removeEventListener('mouseup', up); };
      document.addEventListener('mousemove', move);
      document.addEventListener('mouseup', up);
    });
  }

  // ------------------------------------------------------------------------------------------ start
  async function start() {
    if (window.location.search) window.history.replaceState(null, '', '/');
    $('btn-open').addEventListener('click', () => openEvidenceDialog());
    $('btn-trace').addEventListener('click', traceSelected);
    $('btn-trace-name').addEventListener('click', traceByNameDialog);
    $('btn-trace-batch').addEventListener('click', traceSeveralDialog);
    $('btn-find').addEventListener('click', findDialog);
    $('btn-overview').addEventListener('click', () => setTab('overview'));
    $('btn-options').addEventListener('click', optionsDialog);
    $('btn-about').addEventListener('click', limitationsDialog);
    $('btn-close').addEventListener('click', async () => {
      try { S.app = await api('/api/case/close', {}); resetView(); renderAll(); setStatus('No evidence open'); } catch (problem) { fail(problem); }
    });
    $('btn-quit').addEventListener('click', async () => {
      try { await api('/api/quit', {}); } catch (problem) { /* the server is going away */ }
      fill(document.body, h('div', { class: 'empty', text: 'The front end was closed. The reports of the case are in its case folder. This window can be closed.' }));
    });
    $('filter').addEventListener('input', () => { S.filter = $('filter').value; renderListing(); });
    for (const header of document.querySelectorAll('#listing th')) {
      header.addEventListener('click', () => { const key = header.dataset.sort; S.sort = { key: key, dir: S.sort.key === key ? -S.sort.dir : 1 }; renderListing(); });
    }
    document.addEventListener('click', hideMenu);
    document.addEventListener('keydown', (event) => { if (event.key === 'Escape') { hideMenu(); if (!$('dialog-layer').hidden) closeDialog(); } });
    splitter($('split-left'), $('left'), false);
    splitter($('split-left-inner'), $('tree-pane'), true);
    splitter($('split-mid'), $('listing-pane'), true);
    try {
      S.app = await api('/api/state');
      renderAll();
      const more = await refresh();
      if (more) schedule();
    } catch (problem) { fail(problem); }
  }
  start();
})();
