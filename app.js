// TweedeDijk — client-side encrypted document site on GitHub Pages.
//
// Everything in vault/ is AES-256-GCM encrypted with a key derived (PBKDF2) from
// username + password. Writes (uploads, notes, to-do's, summaries) go straight to the
// GitHub repo through the GitHub API, using a token that is itself stored encrypted
// in vault/secrets.bin. Summaries are generated in the browser with the Claude API.

const REPO = 'MichtyPython/TweedeDijk';
const BRANCH = 'main';
const MODEL = 'claude-opus-5-5';
const SDK_URL = 'https://cdn.jsdelivr.net/npm/@anthropic-ai/sdk@1.6.0/+esm';
const COMMIT_MSG = 'Update vault'; // the repo is public: never put document names in commit messages

const P = {
  config: 'vault/config.json',
  manifest: 'vault/manifest.bin',
  todo: 'vault/todo.bin',
  secrets: 'vault/secrets.bin',
  file: (id) => `vault/files/${id}.bin`,
  summary: (id) => `vault/summaries/${id}.bin`,
  thumb: (id) => `vault/thumbs/${id}.bin`,
};

pdfjsLib.GlobalWorkerOptions.workerSrc =
  'https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js';

const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];
const SESSION_KEY = 'td-key';

let key = null;       // CryptoKey (AES-GCM)
let rawKey = null;    // Uint8Array, used for deterministic document ids
let manifest = { docs: [] };
let todo = { persons: [], items: [] };
let secrets = {};     // { anthropicKey, githubToken }
const busy = new Set();          // doc ids being summarized
const fileCache = new Map();     // id -> ArrayBuffer (decrypted)
const summaryCache = new Map();  // id -> summary object

// ---------- small helpers ----------
function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'value') e.value = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat(2)) if (c != null && c !== false) e.append(c instanceof Node ? c : String(c));
  return e;
}
const pref = {
  get: (k, d) => { try { return localStorage.getItem('td-' + k) ?? d; } catch { return d; } },
  set: (k, v) => { try { localStorage.setItem('td-' + k, v); } catch {} },
};
let toastTimer;
function toast(msg, isError = false) {
  const t = $('#toast');
  t.textContent = msg; t.classList.toggle('err', isError); t.hidden = false;
  clearTimeout(toastTimer); toastTimer = setTimeout(() => (t.hidden = true), isError ? 7000 : 3500);
}
const fmtSize = (n) => n > 1e6 ? (n / 1e6).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1e3)) + ' kB';
const fmtDate = (t) => new Date(t).toLocaleDateString('nl-NL', { day: 'numeric', month: 'short', year: 'numeric' });
const fmtDateTime = (t) => new Date(t).toLocaleString('nl-NL', { dateStyle: 'medium', timeStyle: 'short' });
const uid = () => crypto.randomUUID();
const canWrite = () => !!secrets.githubToken;

// ---------- crypto ----------
const b64d = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
function b64e(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000));
  return btoa(s);
}
async function deriveKey(user, pass, cfg) {
  const base = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(user + '\n' + pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: b64d(cfg.salt), iterations: cfg.iterations, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}
async function encrypt(u8) {
  if (!key) throw new Error('Je bent niet meer ingelogd. Ververs de pagina (Ctrl+F5) en log opnieuw in.');
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, u8));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12); return out;
}
async function decrypt(u8) {
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: u8.slice(0, 12) }, key, u8.slice(12));
}
const encJson = async (obj) => encrypt(new TextEncoder().encode(JSON.stringify(obj)));
const decJson = async (u8) => JSON.parse(new TextDecoder().decode(await decrypt(u8)));

// Same id scheme as tools/encrypt.mjs: HMAC-SHA256(rawKey, SHA256(content)), 32 hex chars.
async function docId(bytes) {
  const hash = await crypto.subtle.digest('SHA-256', bytes);
  const hk = await crypto.subtle.importKey('raw', rawKey, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', hk, hash));
  return [...sig].map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 32);
}

// ---------- storage (GitHub API when a token is set, else the static site) ----------
//
// GitHub's contents API can return the previous version of a file for a while right after a
// write, and rejects writes with 409 when the branch moved underneath. So:
//  - all writes go through one queue (never two commits at once from this browser),
//  - every write remembers the sha it produced, so a stale read can be recognised,
//  - conflicts are retried with increasing waits instead of instantly.
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const written = new Map();   // path -> { sha, prevSha, data } for files this browser wrote
let writeChain = Promise.resolve();
function queued(fn) {
  const p = writeChain.then(fn, fn);
  writeChain = p.catch(() => {});
  return p;
}
function gh(path, opts = {}, accept = 'application/vnd.github+json', token = secrets.githubToken) {
  const url = `https://api.github.com/repos/${REPO}/contents/${path}` + (opts.method ? '' : `?ref=${BRANCH}&_=${Date.now()}`);
  return fetch(url, {
    ...opts, cache: 'no-store',
    headers: { Authorization: `Bearer ${token}`, Accept: accept, 'X-GitHub-Api-Version': '2022-11-28' },
  });
}
async function ghError(r) {
  let msg = `${r.status}`;
  try { msg += ' ' + (await r.json()).message; } catch {}
  return Object.assign(new Error('GitHub: ' + msg), { status: r.status });
}
let tokenBroken = false;   // the stored GitHub token was rejected (expired or revoked)
async function readBin(path) {
  let r = canWrite() && !tokenBroken ? await gh(path, {}, 'application/vnd.github.raw+json') : null;
  if (r && (r.status === 401 || r.status === 403)) { tokenBroken = true; updateWriteState(); r = null; }
  if (!r) r = await fetch(path, { cache: 'no-cache' });   // the published (encrypted) copy
  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`Lezen mislukt (${r.status})`);
  return new Uint8Array(await r.arrayBuffer());
}
async function getSha(path, token) {
  const r = await gh(path, {}, 'application/vnd.github.object+json', token);
  if (r.status === 404) return null;
  if (!r.ok) throw await ghError(r);
  return (await r.json()).sha;
}
// One PUT attempt (inside the write queue). Returns the new blob sha.
function putOnce(path, u8, sha, token = secrets.githubToken) {
  return queued(async () => {
    const body = { message: COMMIT_MSG, content: b64e(u8), branch: BRANCH };
    if (sha) body.sha = sha;
    const r = await gh(path, { method: 'PUT', body: JSON.stringify(body) }, undefined, token);
    if (!r.ok) throw await ghError(r);
    const newSha = (await r.json()).content?.sha;
    written.set(path, { sha: newSha, prevSha: sha || null, data: null });
    return newSha;
  });
}
const isConflict = (e) => e.status === 409 || e.status === 422;
const backoff = (attempt) => sleep(Math.min(8000, 700 * 2 ** attempt));
const MAX_TRIES = 7;   // ~30 seconds of waiting in total
// Overwrite a whole file (uploads, summaries, previews), retrying on conflicts.
async function putBin(path, u8, _sha, token = secrets.githubToken) {
  for (let attempt = 0; ; attempt++) {
    const w = written.get(path);
    let sha = await getSha(path, token);
    if (w && sha === w.prevSha) sha = w.sha;   // stale read of a file we just wrote
    try { return await putOnce(path, u8, sha, token); }
    catch (e) { if (!isConflict(e) || attempt >= MAX_TRIES - 1) throw e; await backoff(attempt); }
  }
}
async function delBin(path) {
  for (let attempt = 0; ; attempt++) {
    const sha = await getSha(path);
    if (!sha) return;
    try {
      return await queued(async () => {
        const r = await gh(path, { method: 'DELETE', body: JSON.stringify({ message: COMMIT_MSG, sha, branch: BRANCH }) });
        if (!r.ok && r.status !== 404) throw await ghError(r);
        written.delete(path);
      });
    } catch (e) { if (!isConflict(e) || attempt >= MAX_TRIES - 1) throw e; await backoff(attempt); }
  }
}
async function loadEnc(path, fallback) {
  const w = written.get(path);
  if (canWrite() && w?.data) {   // don't let a stale read undo our own recent write
    const cur = await readCurrent(path);
    if (!cur || cur.sha === w.prevSha) return structuredClone(w.data);
    return cur.data;
  }
  const bytes = await readBin(path);
  return bytes ? decJson(bytes) : fallback;
}
async function putEnc(path, obj) {
  await putBin(path, await encJson(obj));
}
async function readCurrent(path) {
  const r = await gh(path, {}, 'application/vnd.github.object+json');
  if (r.status === 404) return null;
  if (!r.ok) throw await ghError(r);
  const j = await r.json();
  const bytes = j.encoding === 'base64' && j.content ? b64d(j.content.replace(/\s/g, '')) : await readBin(path);
  return { sha: j.sha, data: await decJson(bytes) };
}
// Read-modify-write with retry, so two people editing at once don't overwrite each other.
async function updateEnc(path, fallback, mutate) {
  for (let attempt = 0; ; attempt++) {
    let cur = await readCurrent(path);
    const w = written.get(path);
    if (w?.data && (!cur || cur.sha === w.prevSha)) cur = { sha: w.sha, data: structuredClone(w.data) };  // stale read
    const data = cur ? cur.data : structuredClone(fallback);
    mutate(data);
    try {
      await putOnce(path, await encJson(data), cur?.sha);
      written.get(path).data = structuredClone(data);
      return data;
    } catch (e) {
      if (!isConflict(e) || attempt >= MAX_TRIES - 1) {
        throw isConflict(e) ? new Error('Opslaan mislukt: GitHub bleef een conflict melden. Probeer het over een minuut opnieuw.') : e;
      }
      await backoff(attempt);
    }
  }
}
// On failure, reload what is really stored, so the screen never shows unsaved changes as saved.
const saveManifest = async (mutate) => {
  mutate(manifest); renderDocs();
  try { manifest = await updateEnc(P.manifest, { docs: [] }, mutate); }
  catch (e) { try { manifest = await loadEnc(P.manifest, manifest); } catch {} renderDocs(); throw e; }
  renderDocs();
};
const saveTodo = async (mutate) => {
  mutate(todo); renderTodo();
  try { todo = await updateEnc(P.todo, { persons: [], items: [] }, mutate); }
  catch (e) { toast('Opslaan mislukt: ' + e.message, true); todo = await loadEnc(P.todo, todo); }
  renderTodo();
};

async function getFile(d) {
  if (!fileCache.has(d.id)) {
    const bytes = await readBin(P.file(d.id));
    if (!bytes) throw new Error('Bestand niet gevonden (misschien nog niet gepubliceerd).');
    fileCache.set(d.id, await decrypt(bytes));
  }
  return fileCache.get(d.id);
}
async function getSummary(d) {
  if (!summaryCache.has(d.id)) summaryCache.set(d.id, await loadEnc(P.summary(d.id), null));
  return summaryCache.get(d.id);
}

// ---------- login ----------
$('#login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = $('#login-btn'), err = $('#login-error');
  btn.disabled = true; btn.textContent = 'Bezig…'; err.hidden = true;
  try {
    const cfg = await (await fetch(P.config, { cache: 'no-cache' })).json();
    key = await deriveKey($('#user').value.trim(), $('#pass').value, cfg);
    rawKey = new Uint8Array(await crypto.subtle.exportKey('raw', key));
    manifest = await loadEnc(P.manifest, null);   // fails if the password is wrong
    if (!manifest) throw new Error('no manifest');
    try { sessionStorage.setItem(SESSION_KEY, b64e(rawKey)); } catch {}
  } catch (ex) {
    console.warn(ex);
    key = rawKey = null;
    // Decrypting with the wrong key fails with an OperationError; anything else is a loading problem.
    err.textContent = ex?.name === 'OperationError' || ex?.message === 'no manifest'
      ? 'Onjuiste gebruikersnaam of wachtwoord. (Vult je browser het wachtwoord automatisch in? Typ het dan eens zelf.)'
      : `De kluis kon niet geladen worden (${ex?.message || ex}). Controleer je internetverbinding en probeer het opnieuw.`;
    err.hidden = false;
    const card = $('#login-form');
    card.classList.remove('shake'); void card.offsetWidth; card.classList.add('shake');
    return;
  } finally {
    btn.disabled = false; btn.textContent = 'Inloggen';
  }
  await afterUnlock();
});

async function resumeSession() {
  let saved = null;
  try { saved = sessionStorage.getItem(SESSION_KEY); } catch {}
  if (!saved) return;
  try {
    rawKey = b64d(saved);
    key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', true, ['encrypt', 'decrypt']);
    manifest = await loadEnc(P.manifest, null);
    if (!manifest) throw new Error('no manifest');
  } catch { try { sessionStorage.removeItem(SESSION_KEY); } catch {} key = rawKey = null; return; }
  await afterUnlock();
}

// Runs once the key is known to be right. A problem while loading or drawing is reported, but never
// throws the key away: the app stays usable (and able to save) instead of half-logged-in.
async function afterUnlock() {
  try { secrets = (await loadEnc(P.secrets, {})) || {}; } catch { secrets = {}; }
  if (canWrite()) {
    try { manifest = await loadEnc(P.manifest, manifest); } catch (e) { console.warn(e); }
  }
  try { todo = await loadEnc(P.todo, { persons: [], items: [] }); } catch { todo = { persons: [], items: [] }; }
  $('#login').hidden = true;
  $('#app').hidden = false;
  for (const step of [updateWriteState, renderDocs, renderTodo]) {
    try { step(); } catch (e) { console.error(e); toast('Er ging iets mis bij het laden: ' + e.message, true); }
  }
}

$('#logout').addEventListener('click', () => {
  try { sessionStorage.removeItem(SESSION_KEY); } catch {}
  location.reload();
});

function updateWriteState(root = document) {
  const banner = $('#readonly-banner');
  banner.hidden = canWrite() && !tokenBroken;
  banner.firstChild.textContent = tokenBroken
    ? 'De GitHub-token werkt niet meer (verlopen?). Je ziet de laatst gepubliceerde versie; opslaan lukt pas met een nieuwe token. '
    : 'Alleen-lezen: er is nog geen GitHub-token ingesteld, dus uploaden en opslaan werkt nog niet. ';
  for (const b of $$('[data-write]', root)) {
    b.disabled = !canWrite();
    if (!canWrite()) b.title = 'Stel eerst een GitHub-token in (Instellingen)';
  }
}

// ---------- navigation ----------
function show(view) {
  for (const v of $$('.view')) v.hidden = v.id !== `view-${view}`;
  for (const b of $$('#tabs button')) b.classList.toggle('active', b.dataset.view === view || (view === 'viewer' && b.dataset.view === 'docs'));
  window.scrollTo(0, 0);
}
for (const b of $$('#tabs button')) {
  b.addEventListener('click', async () => {
    show(b.dataset.view);
    if (b.dataset.view === 'planning') renderPlanning();   // the calendar only loads once the tab is opened
    if (!canWrite()) return;
    try {   // pick up changes made by others
      if (b.dataset.view === 'docs') { manifest = await loadEnc(P.manifest, manifest); renderDocs(); }
      if (b.dataset.view === 'todo') { todo = await loadEnc(P.todo, todo); renderTodo(); }
    } catch (e) { console.warn(e); }
  });
}

// ---------- modal ----------
const modal = $('#modal');
function openModal({ title, body, actions = [], wide = false }) {
  const inner = $('.modal-inner', modal);
  inner.replaceChildren(
    el('div', { class: 'modal-head' }, el('h2', {}, title),
      el('button', { class: 'ghost small', onclick: closeModal, 'aria-label': 'Sluiten' }, '✕')),
    el('div', { class: 'modal-body' }, body),
    el('div', { class: 'modal-foot' }, actions));
  modal.classList.toggle('wide', wide);
  if (!modal.open) modal.showModal();
  updateWriteState(modal);
}
function closeModal() { if (modal.open) modal.close(); }
modal.addEventListener('click', (e) => { if (e.target === modal) closeModal(); });

// ---------- documents ----------
let layout = pref.get('layout', 'tiles');
for (const b of $$('[data-layout]')) {
  b.addEventListener('click', () => { layout = b.dataset.layout; pref.set('layout', layout); renderDocs(); });
}
$('#doc-filter').addEventListener('input', () => renderDocs());

// ----- folders -----
// Stored in the manifest: manifest.folders = [{ id, name, parent }] and doc.folder = folder id.
// Both fields are optional. A document or folder whose folder no longer exists (or that ended up
// in a loop through simultaneous moves) shows up at the top level, so nothing is ever hidden.
let currentFolder = pref.get('folder', '') || null;
let searching = false;
const allFolders = () => manifest.folders || [];
const folderById = (id) => (id ? allFolders().find((f) => f.id === id) || null : null);
function parentOf(f) {
  const seen = new Set([f.id]);
  for (let p = folderById(f.parent); p; p = folderById(p.parent)) {
    if (seen.has(p.id)) return null;
    seen.add(p.id);
  }
  return folderById(f.parent) ? f.parent : null;
}
const docFolder = (d) => (folderById(d.folder) ? d.folder : null);
function folderPath(id) {
  const path = [], seen = new Set();
  for (let f = folderById(id); f && !seen.has(f.id); f = folderById(parentOf(f))) { seen.add(f.id); path.unshift(f); }
  return path;
}
const pathLabel = (id) => folderPath(id).map((f) => f.name).join(' / ');
const folderLabel = (id) => (id ? `“${folderById(id)?.name || '?'}”` : 'Alle documenten');
const byName = (a, b) => a.name.localeCompare(b.name, 'nl', { numeric: true });
const subfolders = (id) => allFolders().filter((f) => parentOf(f) === id).sort(byName);
const isInside = (id, ancestorId) => folderPath(id).some((f) => f.id === ancestorId);
const countDocsIn = (id) => manifest.docs.filter((d) => { const f = docFolder(d); return f && isInside(f, id); }).length;

function openFolder(id) {
  currentFolder = folderById(id) ? id : null;
  pref.set('folder', currentFolder || '');
  $('#doc-filter').value = '';
  renderDocs();
  window.scrollTo(0, 0);
}

// Drag a document onto a folder or a breadcrumb to move it.
const DRAG_TYPE = 'application/x-td-doc';
function makeDraggable(node, d) {
  if (!canWrite()) return node;
  node.draggable = true;
  node.addEventListener('dragstart', (e) => { e.dataTransfer.setData(DRAG_TYPE, d.id); e.dataTransfer.effectAllowed = 'move'; });
  return node;
}
function dropTarget(node, folderId) {
  node.addEventListener('dragover', (e) => {
    if (!canWrite() || !e.dataTransfer.types.includes(DRAG_TYPE)) return;
    e.preventDefault(); node.classList.add('drop');
  });
  node.addEventListener('dragleave', () => node.classList.remove('drop'));
  node.addEventListener('drop', (e) => {
    node.classList.remove('drop');
    const d = manifest.docs.find((x) => x.id === e.dataTransfer.getData(DRAG_TYPE));
    if (!d) return;
    e.preventDefault();
    moveDoc(d, folderId).catch((err) => toast('Verplaatsen mislukt: ' + err.message, true));
  });
  return node;
}

function renderCrumbs() {
  const nav = $('#doc-crumbs');
  if (searching) { nav.replaceChildren(el('span', { class: 'muted' }, 'Zoekresultaten in alle mappen')); return; }
  const path = folderPath(currentFolder);
  const crumb = (id, label, isLast) => dropTarget(
    el('button', { class: 'crumb' + (isLast ? ' current' : ''), onclick: () => openFolder(id) }, label), id);
  const items = [crumb(null, 'Alle documenten', !path.length)];
  path.forEach((f, i) => items.push(el('span', { class: 'sep', 'aria-hidden': 'true' }, '›'), crumb(f.id, f.name, i === path.length - 1)));
  const f = folderById(currentFolder);
  if (f) {
    items.push(el('span', { class: 'crumb-actions' },
      el('button', { class: 'ghost small', 'data-write': true, onclick: () => renameFolder(f) }, 'Hernoemen'),
      el('button', { class: 'ghost small', 'data-write': true, onclick: () => moveFolderDialog(f) }, 'Verplaatsen'),
      el('button', { class: 'danger small', 'data-write': true, onclick: () => deleteFolder(f) }, 'Map verwijderen')));
  }
  nav.replaceChildren(...items);
}

function folderCard(f) {
  const n = countDocsIn(f.id), s = subfolders(f.id).length;
  const info = [n && `${n} document${n === 1 ? '' : 'en'}`, s && `${s} map${s === 1 ? '' : 'pen'}`].filter(Boolean).join(' · ') || 'leeg';
  return dropTarget(el('button', { class: 'folder-card', title: pathLabel(f.id), onclick: () => openFolder(f.id) },
    el('span', { class: 'folder-icon', 'aria-hidden': 'true' }),
    el('span', { class: 'folder-text' },
      el('b', {}, f.name),
      el('small', {}, searching && parentOf(f) ? `in ${pathLabel(parentOf(f))} · ${info}` : info))), f.id);
}

function renderDocs() {
  for (const b of $$('[data-layout]')) b.classList.toggle('active', b.dataset.layout === layout);
  if (currentFolder && !folderById(currentFolder)) currentFolder = null;   // deleted (maybe by someone else)
  const q = $('#doc-filter').value.trim().toLowerCase();
  searching = !!q;
  const docs = [...manifest.docs]
    .sort((a, b) => (b.added || b.modified || 0) - (a.added || a.modified || 0))
    .filter((d) => q
      ? [d.title, d.name, d.ai?.uitleg, ...(d.ai?.inhoud || []), pathLabel(docFolder(d))].join(' ').toLowerCase().includes(q)
      : docFolder(d) === currentFolder);
  const subs = q ? allFolders().filter((f) => f.name.toLowerCase().includes(q)).sort(byName) : subfolders(currentFolder);

  renderCrumbs();
  const grid = $('#doc-folders');
  grid.replaceChildren(...subs.map(folderCard));
  grid.hidden = !subs.length;

  const empty = $('#doc-empty');
  empty.hidden = docs.length > 0 || subs.length > 0;
  if (!manifest.docs.length && !allFolders().length) empty.replaceChildren('Nog geen documenten. Klik op ', el('b', {}, '+ PDF toevoegen'), '.');
  else if (q) empty.replaceChildren('Niets gevonden.');
  else empty.replaceChildren('Deze map is leeg. Voeg een PDF toe, of sleep een document naar deze map.');

  const tiles = $('#doc-tiles'), table = $('#doc-table');
  tiles.hidden = layout !== 'tiles' || !docs.length; table.hidden = layout !== 'list' || !docs.length;
  if (layout === 'tiles') tiles.replaceChildren(...docs.map(docTile));
  else $('tbody', table).replaceChildren(...docs.map(docRow));
  updateWriteState($('#view-docs'));
}

// Choose a folder from a tree. `exclude` hides that folder and everything inside it.
function folderSelect(selected, exclude) {
  const sel = el('select', {}, el('option', { value: '' }, 'Alle documenten (bovenste niveau)'));
  const walk = (parent, depth) => {
    for (const f of subfolders(parent)) {
      if (f.id === exclude) continue;
      sel.append(el('option', { value: f.id }, '\u00a0\u00a0\u00a0'.repeat(depth) + '📁 ' + f.name));
      walk(f.id, depth + 1);
    }
  };
  walk(null, 1);
  sel.value = selected || '';
  return sel;
}
function moveDialog(title, current, exclude, onMove) {
  const sel = folderSelect(current, exclude);
  const go = el('button', { 'data-write': true }, 'Verplaatsen');
  go.addEventListener('click', async () => {
    go.disabled = true; go.textContent = 'Bezig…';
    try { await onMove(sel.value || null); closeModal(); }
    catch (e) { toast('Verplaatsen mislukt: ' + e.message, true); go.disabled = false; go.textContent = 'Verplaatsen'; }
  });
  openModal({
    title,
    body: [el('label', {}, 'Naar map', sel),
           !allFolders().length && el('p', { class: 'hint' }, 'Er zijn nog geen mappen. Maak er eerst een met + Map.')],
    actions: [el('button', { class: 'ghost', onclick: closeModal }, 'Annuleren'), go],
  });
}
async function moveDoc(d, folderId) {
  if (docFolder(d) === folderId) return;
  await saveManifest((m) => {
    const x = m.docs.find((y) => y.id === d.id);
    if (!x) return;
    if (folderId) x.folder = folderId; else delete x.folder;
  });
  toast(`“${d.title}” verplaatst naar ${folderLabel(folderId)}.`);
}
const moveDocDialog = (d) => moveDialog(`“${d.title}” verplaatsen`, docFolder(d), null, (to) => moveDoc(d, to));

function folderNameDialog(title, initial, onSave) {
  const input = el('input', { value: initial, placeholder: 'Naam van de map', maxlength: '120' });
  const go = el('button', { 'data-write': true }, 'Opslaan');
  const submit = async () => {
    const name = input.value.trim();
    if (!name) return input.focus();
    go.disabled = true;
    try { await onSave(name); closeModal(); }
    catch (e) { toast('Opslaan mislukt: ' + e.message, true); go.disabled = false; }
  };
  go.addEventListener('click', submit);
  input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); submit(); } });
  openModal({ title, body: [el('label', {}, 'Naam', input)], actions: [el('button', { class: 'ghost', onclick: closeModal }, 'Annuleren'), go] });
  input.focus(); input.select();
}
const nameTaken = (name, parent, exceptId) =>
  subfolders(parent).some((f) => f.id !== exceptId && f.name.toLocaleLowerCase('nl') === name.toLocaleLowerCase('nl'));

$('#add-folder').addEventListener('click', () => {
  const parent = currentFolder;
  folderNameDialog(parent ? `Nieuwe map in ${folderLabel(parent)}` : 'Nieuwe map', '', async (name) => {
    if (nameTaken(name, parent)) throw new Error('hier bestaat al een map met die naam.');
    const f = { id: uid(), name, parent, created: Date.now() };
    await saveManifest((m) => { m.folders ||= []; if (!m.folders.some((x) => x.id === f.id)) m.folders.push(f); });
    toast(`Map “${name}” gemaakt.`);
  });
});
function renameFolder(f) {
  folderNameDialog('Map hernoemen', f.name, async (name) => {
    if (name === f.name) return;
    if (nameTaken(name, parentOf(f), f.id)) throw new Error('hier bestaat al een map met die naam.');
    await saveManifest((m) => { const x = (m.folders || []).find((y) => y.id === f.id); if (x) x.name = name; });
    toast('Map hernoemd.');
  });
}
function moveFolderDialog(f) {
  moveDialog(`Map “${f.name}” verplaatsen`, parentOf(f), f.id, async (to) => {
    if (to === parentOf(f)) return;
    if (to && (to === f.id || isInside(to, f.id))) throw new Error('een map kan niet in zichzelf.');
    if (nameTaken(f.name, to, f.id)) throw new Error('daar bestaat al een map met die naam.');
    await saveManifest((m) => { const x = (m.folders || []).find((y) => y.id === f.id); if (x) x.parent = to; });
    toast(`Map verplaatst naar ${folderLabel(to)}.`);
  });
}
// Deleting a folder never deletes documents: its contents move up one level.
async function deleteFolder(f) {
  const n = countDocsIn(f.id), s = subfolders(f.id).length, up = parentOf(f);
  const msg = n || s
    ? `Map “${f.name}” verwijderen?\n\nEr wordt niets verwijderd: de inhoud (${n} document${n === 1 ? '' : 'en'}${s ? `, ${s} map${s === 1 ? '' : 'pen'}` : ''}) komt in ${folderLabel(up)} te staan.`
    : `Lege map “${f.name}” verwijderen?`;
  if (!confirm(msg)) return;
  try {
    await saveManifest((m) => {
      const folders = m.folders || [];
      const x = folders.find((y) => y.id === f.id);
      if (!x) return;
      const parent = folders.some((p) => p.id === x.parent && p.id !== x.id) ? x.parent : null;
      for (const d of m.docs) if (d.folder === x.id) { if (parent) d.folder = parent; else delete d.folder; }
      for (const c of folders) if (c.parent === x.id) c.parent = parent;
      m.folders = folders.filter((y) => y.id !== x.id);
    });
    if (currentFolder === f.id) openFolder(up);
    toast('Map verwijderd.');
  } catch (e) { toast('Verwijderen mislukt: ' + e.message, true); }
}

// Editable title. Only doc.title changes; doc.name (the original file name) stays as it is.
function titleEditor(d, tag) {
  const wrap = el('div', { class: 'title-wrap' });
  const stop = (e) => e.stopPropagation();
  const view = () => wrap.replaceChildren(
    el(tag, { class: 'title-text', title: `Bestand: ${d.name}` }, d.title),
    el('button', { class: 'icon-btn', 'data-write': true, disabled: !canWrite(), title: 'Titel wijzigen',
                   'aria-label': 'Titel wijzigen', onclick: (e) => { stop(e); edit(); } }, '✎'));
  const edit = () => {
    // A draggable parent would swallow text selection inside the input.
    const input = el('input', { class: 'title-input', value: d.title, 'aria-label': 'Titel', onclick: stop });
    const dragParent = wrap.closest('[draggable="true"]');
    if (dragParent) { dragParent.draggable = false; input.addEventListener('blur', () => setTimeout(() => { dragParent.draggable = true; }, 0)); }
    const save = async () => {
      const t = input.value.trim();
      if (!t || t === d.title) return view();
      input.disabled = true;
      try {
        await saveManifest((m) => { const x = m.docs.find((y) => y.id === d.id); if (x) x.title = t; });
        toast('Titel aangepast.');
      } catch (e) { toast('Opslaan mislukt: ' + e.message, true); view(); }
    };
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); save(); }
      if (e.key === 'Escape') { e.preventDefault(); view(); }
    });
    wrap.replaceChildren(input,
      el('button', { class: 'small', onclick: (e) => { stop(e); save(); } }, 'Opslaan'),
      el('button', { class: 'ghost small', onclick: (e) => { stop(e); view(); } }, 'Annuleren'));
    input.focus(); input.select();
  };
  view();
  return wrap;
}

// ----- first-page previews -----
// Rendered once, then stored encrypted in vault/thumbs/<id>.bin so later visits are fast.
const thumbUrls = new Map();   // id -> object URL, or null when no preview is possible
const thumbQueue = [];
let thumbRunning = false;
const thumbObserver = new IntersectionObserver((entries) => {
  for (const e of entries) if (e.isIntersecting) { thumbObserver.unobserve(e.target); thumbQueue.push(e.target.dataset.id); runThumbs(); }
}, { rootMargin: '400px' });

function thumbEl(d) {
  const box = el('button', { class: 'thumb', 'aria-label': `${d.title} openen`, onclick: () => openDoc(d) });
  box.dataset.id = d.id;
  if (thumbUrls.has(d.id)) setThumb(box, thumbUrls.get(d.id));
  else { box.append(el('span', { class: 'spinner' })); thumbObserver.observe(box); }
  return box;
}
function setThumb(box, url) {
  box.replaceChildren(url ? el('img', { src: url, alt: '' }) : el('span', { class: 'thumb-fallback' }, 'PDF'));
}
async function runThumbs() {
  if (thumbRunning) return;
  thumbRunning = true;
  while (thumbQueue.length) {
    const id = thumbQueue.shift();
    const d = manifest.docs.find((x) => x.id === id);
    if (!d || thumbUrls.has(id)) continue;
    let url = null;
    try { url = await loadThumb(d); } catch (e) { console.warn('preview', d.title, e); }
    thumbUrls.set(id, url);
    for (const b of $$(`.thumb[data-id="${id}"]`)) setThumb(b, url);
  }
  thumbRunning = false;
}
async function loadThumb(d) {
  let jpg;
  const stored = await readBin(P.thumb(d.id)).catch(() => null);
  if (stored) jpg = await decrypt(stored);
  else {
    jpg = await renderThumb(d);
    if (canWrite()) putBin(P.thumb(d.id), await encrypt(new Uint8Array(jpg))).catch((e) => console.warn('preview opslaan', e));
  }
  return URL.createObjectURL(new Blob([jpg], { type: 'image/jpeg' }));
}
async function renderThumb(d) {
  // Decrypt without filling the file cache, so 50 previews don't keep 50 PDFs in memory.
  let buf = fileCache.get(d.id);
  if (!buf) {
    const bytes = await readBin(P.file(d.id));
    if (!bytes) throw new Error('bestand niet gevonden');
    buf = await decrypt(bytes);
  }
  const pdf = await pdfjsLib.getDocument({ data: new Uint8Array(buf.slice(0)) }).promise;
  try {
    const page = await pdf.getPage(1);
    const vp = page.getViewport({ scale: 360 / page.getViewport({ scale: 1 }).width });
    const c = document.createElement('canvas');
    c.width = Math.round(vp.width); c.height = Math.round(vp.height);
    const ctx = c.getContext('2d');
    ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, c.width, c.height);
    await page.render({ canvasContext: ctx, viewport: vp }).promise;
    const blob = await new Promise((r) => c.toBlob(r, 'image/jpeg', 0.8));
    return blob.arrayBuffer();
  } finally { pdf.destroy(); }
}

function docRow(d) {
  const n = d.notes?.length || 0, where = searching && docFolder(d) ? pathLabel(docFolder(d)) : '';
  return makeDraggable(el('tr', { onclick: () => openDoc(d) },
    el('td', { class: 'name' }, titleEditor(d, 'span'), where && el('div', { class: 'doc-path' }, '📁 ' + where)),
    el('td', {}, busy.has(d.id) ? 'Claude is bezig…' : (d.ai?.inhoud || []).join(', ') || '—'),
    el('td', {}, fmtDate(d.added || d.modified)),
    el('td', {}, fmtSize(d.size)),
    el('td', {}, n ? String(n) : ''),
    el('td', {}, el('button', { class: 'ghost small', 'data-write': true, title: 'Naar een andere map verplaatsen',
                                onclick: (e) => { e.stopPropagation(); moveDocDialog(d); } }, 'Verplaatsen'))), d);
}

function docTile(d) {
  const ai = d.ai, isPdf = d.ext === 'pdf', notes = d.notes || [];
  const fileTitle = d.name.replace(/\.[^.]+$/, '');
  const tile = el('div', { class: 'tile-main' },
    el('header', {},
      el('div', { style: 'flex:1;min-width:200px' },
        titleEditor(d, 'h3'),
        el('div', { class: 'meta' },
          searching && docFolder(d) ? `📁 ${pathLabel(docFolder(d))} · ` : '',
          `${d.ext.toUpperCase()} · ${fmtSize(d.size)} · toegevoegd ${fmtDate(d.added || d.modified)}`,
          d.title !== fileTitle ? ` · bestand: ${d.name}` : '')),
      el('div', { class: 'actions' },
        el('button', { class: 'ghost small', onclick: () => openDoc(d) }, 'Openen'),
        el('button', { class: 'ghost small', 'data-write': true, onclick: () => noteDialog(d) }, '+ Notitie'),
        el('button', { class: 'ghost small', 'data-write': true, onclick: () => moveDocDialog(d) }, 'Verplaatsen'),
        isPdf && el('button', { class: 'ghost small', 'data-write': true, disabled: busy.has(d.id), onclick: () => refreshDialog(d) }, '↻ Vernieuwen'),
        el('button', { class: 'danger small', 'data-write': true, onclick: () => deleteDoc(d) }, 'Verwijderen'))));

  if (busy.has(d.id)) {
    tile.append(el('div', { class: 'busy' }, el('span', { class: 'spinner' }), 'Claude leest het document…'));
  } else if (!ai) {
    tile.append(el('p', { class: 'muted', style: 'margin:0' }, 'Nog geen samenvatting. ',
      isPdf && el('button', { class: 'linkish', 'data-write': true, onclick: () => refreshDialog(d) }, 'Laat Claude samenvatten')));
  } else {
    tile.append(
      el('div', {}, el('div', { class: 'field-label' }, 'Wat is het'), el('div', { class: 'uitleg' }, ai.uitleg)),
      el('div', { class: 'summary-box', role: 'button', tabindex: '0', onclick: () => openSummary(d),
                  onkeydown: (e) => { if (e.key === 'Enter') openSummary(d); } },
        el('div', { class: 'field-label' }, 'Samenvatting'),
        el('p', {}, ai.kort),
        el('span', { class: 'more' }, 'Volledige samenvatting openen →')));
  }
  if (notes.length) {
    tile.append(el('div', { class: 'tile-foot' },
      el('button', { class: 'linkish', onclick: () => openSummary(d) }, `📝 ${notes.length} ${notes.length === 1 ? 'notitie' : 'notities'}`)));
  }
  return makeDraggable(el('article', { class: 'doc-tile' + (isPdf ? ' has-thumb' : '') }, isPdf && thumbEl(d), tile), d);
}

let viewerToken = 0;
async function openDoc(d) {
  closeModal();
  const token = ++viewerToken;
  show('viewer');
  $('#viewer-title').textContent = d.title;
  const body = $('#viewer-body');
  body.replaceChildren(el('p', { class: 'muted' }, 'Ontsleutelen…'));
  let buf;
  try { buf = await getFile(d); } catch (e) { body.replaceChildren(el('p', { class: 'error' }, e.message)); return; }
  if (token !== viewerToken) return;
  const url = URL.createObjectURL(new Blob([buf], { type: d.mime }));
  const dl = $('#download'); dl.href = url; dl.download = d.name;
  body.replaceChildren();
  if (d.ext === 'pdf') {
    const pdf = await pdfjsLib.getDocument({ data: new Uint8Array(buf.slice(0)) }).promise;
    const width = Math.min(body.clientWidth || 800, 1000);
    for (let i = 1; i <= pdf.numPages; i++) {
      if (token !== viewerToken) return;
      const page = await pdf.getPage(i);
      const scale = (width / page.getViewport({ scale: 1 }).width) * (window.devicePixelRatio || 1);
      const vp = page.getViewport({ scale });
      const c = el('canvas'); c.width = vp.width; c.height = vp.height; c.style.width = width + 'px';
      body.append(c);
      await page.render({ canvasContext: c.getContext('2d'), viewport: vp }).promise;
    }
  } else if (d.mime?.startsWith('image/')) {
    body.append(el('img', { src: url, alt: d.title, style: 'max-width:100%' }));
  } else {
    body.append(el('p', { class: 'muted' }, 'Geen voorbeeld beschikbaar voor dit bestandstype. Gebruik Download.'));
  }
}
$('#back').addEventListener('click', () => show('docs'));

// ----- summary popup -----
async function openSummary(d) {
  d = manifest.docs.find((x) => x.id === d.id) || d;
  openModal({ title: d.title, wide: true, body: el('p', { class: 'muted' }, 'Laden…') });
  let s = null;
  try { s = d.ai ? await getSummary(d) : null; } catch (e) { console.warn(e); }
  const notes = [...(d.notes || [])].sort((a, b) => b.t - a.t);
  const body = [];
  if (notes.length) {
    body.push(el('div', { class: 'notes-block' },
      el('div', { class: 'field-label' }, 'Notities'),
      notes.map((n) => el('div', { class: 'note' },
        el('p', {}, n.text, el('small', {}, `${n.author || 'Anoniem'} · ${fmtDateTime(n.t)}`)),
        el('button', { class: 'ghost small', 'data-write': true, onclick: () => deleteNote(d, n.id) }, 'Verwijder')))));
  }
  if (s?.samenvatting) {
    if (d.ai?.uitleg) body.push(el('p', { class: 'muted', style: 'margin:0' }, d.ai.uitleg));
    const md = el('div', { class: 'markdown' });
    md.innerHTML = DOMPurify.sanitize(marked.parse(s.samenvatting));
    body.push(md);
    body.push(el('div', { class: 'prompt-used' },
      `Gegenereerd door Claude op ${fmtDateTime(s.generatedAt)}`,
      s.prompt ? ` · Instructies: “${s.prompt}”` : ''));
  } else {
    body.push(el('p', { class: 'muted' }, 'Nog geen samenvatting voor dit document.'));
  }
  openModal({
    title: d.title, wide: true, body,
    actions: [
      el('button', { class: 'ghost', 'data-write': true, onclick: () => noteDialog(d, true) }, '+ Notitie'),
      d.ext === 'pdf' && el('button', { class: 'ghost', 'data-write': true, onclick: () => refreshDialog(d) }, '↻ Vernieuwen'),
      el('button', { class: 'ghost', onclick: () => openDoc(d) }, 'Document openen'),
      el('button', { onclick: closeModal }, 'Sluiten'),
    ],
  });
}

// ----- notes -----
function personSelect(id, includeNone, noneLabel = 'Anoniem', selected = '') {
  return el('select', { id },
    includeNone && el('option', { value: '' }, noneLabel),
    todo.persons.map((p) => el('option', { value: p, selected: p === selected }, p)));
}
function noteDialog(d, backToSummary = false) {
  const text = el('textarea', { rows: '5', placeholder: 'Schrijf een notitie…' });
  const author = personSelect('note-author', true, 'Anoniem', pref.get('me', ''));
  const save = el('button', { 'data-write': true, onclick: async () => {
    const t = text.value.trim(); if (!t) return text.focus();
    save.disabled = true; save.textContent = 'Opslaan…';
    pref.set('me', author.value);
    const note = { id: uid(), text: t, author: author.value, t: Date.now() };
    try {
      await saveManifest((m) => { const x = m.docs.find((y) => y.id === d.id); if (x && !(x.notes ||= []).some((n) => n.id === note.id)) x.notes.push(note); });
      toast('Notitie opgeslagen.');
      backToSummary ? openSummary(d) : closeModal();
    } catch (e) { toast('Opslaan mislukt: ' + e.message, true); save.disabled = false; save.textContent = 'Opslaan'; }
  } }, 'Opslaan');
  openModal({
    title: `Notitie bij “${d.title}”`,
    body: [el('label', {}, 'Notitie', text), el('label', {}, 'Van', author),
           el('p', { class: 'hint' }, 'Notities staan bovenaan de samenvatting van dit document.')],
    actions: [el('button', { class: 'ghost', onclick: () => (backToSummary ? openSummary(d) : closeModal()) }, 'Annuleren'), save],
  });
  text.focus();
}
async function deleteNote(d, noteId) {
  if (!confirm('Deze notitie verwijderen?')) return;
  try {
    await saveManifest((m) => { const x = m.docs.find((y) => y.id === d.id); if (x) x.notes = (x.notes || []).filter((n) => n.id !== noteId); });
    openSummary(d);
  } catch (e) { toast('Verwijderen mislukt: ' + e.message, true); }
}

async function deleteDoc(d) {
  if (!confirm(`“${d.title}” verwijderen? Dit verwijdert ook de samenvatting en notities.`)) return;
  try {
    await delBin(P.file(d.id));
    await delBin(P.summary(d.id));
    await delBin(P.thumb(d.id));
    await saveManifest((m) => { m.docs = m.docs.filter((x) => x.id !== d.id); });
    fileCache.delete(d.id); summaryCache.delete(d.id);
    toast('Document verwijderd.');
  } catch (e) { toast('Verwijderen mislukt: ' + e.message, true); }
}

// ----- add PDF -----
$('#add-pdf').addEventListener('click', () => {
  const target = folderById(currentFolder) ? currentFolder : null;   // new documents go into the open folder
  const input = el('input', { type: 'file', accept: 'application/pdf,.pdf', multiple: true });
  const hasKey = !!secrets.anthropicKey;
  const doSum = el('input', { type: 'checkbox', checked: hasKey, disabled: !hasKey });
  const instr = el('textarea', { rows: '3', placeholder: 'Optioneel: instructies voor de samenvatting, bijv. “let vooral op kosten en planning”' });
  const instrWrap = el('label', {}, 'Instructies voor Claude (optioneel)', instr);
  instrWrap.hidden = !hasKey;
  doSum.addEventListener('change', () => (instrWrap.hidden = !doSum.checked));
  const list = el('ul', { class: 'file-list' });
  const go = el('button', { 'data-write': true }, 'Uploaden');
  const cancel = el('button', { class: 'ghost', onclick: closeModal }, 'Annuleren');

  go.addEventListener('click', async () => {
    const files = [...input.files];
    if (!files.length) return toast('Kies eerst een of meer PDF-bestanden.', true);
    go.disabled = cancel.disabled = input.disabled = true; go.textContent = 'Bezig…';
    const added = []; let failed = 0;
    for (const f of files) {
      const li = el('li', {}, `${f.name}: versleutelen…`); list.append(li);
      try {
        const bytes = new Uint8Array(await f.arrayBuffer());
        if (bytes.length > 90e6) throw new Error('te groot (max 90 MB)');
        const id = await docId(bytes);
        const existing = manifest.docs.find((x) => x.id === id);
        if (existing) { li.textContent = `${f.name}: staat er al (in ${folderLabel(docFolder(existing))})`; continue; }
        if (await getSha(P.file(id))) {
          li.textContent = `${f.name}: stond al in de kluis, wordt weer aan de lijst toegevoegd…`;
        } else {
          const enc = await encrypt(bytes);
          li.textContent = `${f.name}: uploaden…`;
          await putBin(P.file(id), enc);
        }
        const doc = { id, name: f.name, title: f.name.replace(/\.[^.]+$/, ''), ext: 'pdf', mime: 'application/pdf',
                      size: f.size, added: Date.now(), notes: [] };
        if (target) doc.folder = target;
        await saveManifest((m) => { if (!m.docs.some((x) => x.id === id)) m.docs.push(doc); });
        fileCache.set(id, bytes.buffer);
        added.push(doc);
        li.textContent = `${f.name}: klaar`; li.className = 'ok';
      } catch (e) {
        failed++; li.textContent = `${f.name}: mislukt — ${e.message}`; li.className = 'err';
      }
    }
    if (!failed) closeModal();
    else { go.textContent = 'Klaar'; cancel.disabled = false; cancel.textContent = 'Sluiten'; }
    if (added.length) toast(`${added.length} document(en) toegevoegd.`);
    if (doSum.checked) for (const d of added) await summarize(d, instr.value.trim());
  });

  openModal({
    title: 'PDF toevoegen',
    body: [
      el('label', {}, "PDF-bestand(en)", input),
      el('label', { class: 'check' }, doSum, 'Laat Claude een samenvatting maken'),
      !hasKey && el('p', { class: 'hint' }, 'Samenvatten kan pas als er een Claude API-sleutel is ingesteld (Instellingen).'),
      instrWrap, list,
      el('p', { class: 'hint' }, `Komt in: ${target ? pathLabel(target) : 'Alle documenten (bovenste niveau)'}. ` +
        'Bestanden worden in je browser versleuteld voordat ze naar GitHub gaan.'),
    ],
    actions: [cancel, go],
  });
});

// ----- Claude -----
const SUMMARY_SCHEMA = {
  type: 'object',
  properties: {
    inhoud: { type: 'array', items: { type: 'string' }, description: '3 tot 6 trefwoorden (elk 1 tot 3 woorden) die de inhoud typeren' },
    uitleg: { type: 'string', description: '1 à 2 zinnen: wat voor document dit is' },
    kort: { type: 'string', description: 'korte samenvatting van 2 à 3 zinnen' },
    samenvatting: { type: 'string', description: 'volledige samenvatting in Markdown' },
  },
  required: ['inhoud', 'uitleg', 'kort', 'samenvatting'],
  additionalProperties: false,
};
const SYSTEM_PROMPT =
  'Je vat documenten samen voor een kleine Nederlandse werkgroep (TweedeDijk). ' +
  'Schrijf altijd in helder, zakelijk Nederlands. Baseer je uitsluitend op wat er in het document staat; ' +
  'als iets niet in het document staat, verzin het dan niet.';

function userPrompt(d, extra) {
  return [
    `Analyseer het bijgevoegde document (“${d.name}”) en vul de velden in:`,
    '- inhoud: 3 tot 6 trefwoorden (elk 1 tot 3 woorden) die de inhoud typeren.',
    '- uitleg: 1 à 2 zinnen over wat voor document dit is (soort document, afzender of doel, datum als die bekend is).',
    '- kort: een korte samenvatting van 2 à 3 zinnen voor op de overzichtstegel.',
    '- samenvatting: een volledige samenvatting in Markdown met kopjes en opsommingstekens: de hoofdpunten, ' +
      'belangrijke cijfers, data en besluiten, en eventuele actiepunten of open vragen.',
    extra ? `\nExtra instructies van de gebruiker (gelden vooral voor de samenvatting):\n${extra}` : '',
  ].join('\n');
}

async function askClaude(d, pdfBytes, extra) {
  if (pdfBytes.length > 30e6) throw new Error('PDF is te groot voor Claude (max ongeveer 30 MB).');
  const { default: Anthropic } = await import(SDK_URL);
  const client = new Anthropic({ apiKey: secrets.anthropicKey, dangerouslyAllowBrowser: true });
  const stream = client.beta.messages.stream({
    model: MODEL,
    max_tokens: 64000,
    betas: ['server-side-fallback-2026-07-01'],
    fallbacks: 'default',
    output_config: { effort: 'medium', format: { type: 'json_schema', schema: SUMMARY_SCHEMA } },
    system: SYSTEM_PROMPT,
    messages: [{
      role: 'user',
      content: [
        { type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: b64e(pdfBytes) } },
        { type: 'text', text: userPrompt(d, extra) },
      ],
    }],
  });
  const msg = await stream.finalMessage();
  if (msg.stop_reason === 'refusal') throw new Error('Claude heeft dit document geweigerd.');
  if (msg.stop_reason === 'max_tokens') throw new Error('het antwoord werd afgebroken (te lang).');
  const text = msg.content.filter((b) => b.type === 'text').map((b) => b.text).join('');
  return { ...JSON.parse(text), model: msg.model };
}

async function summarize(d, extra = '') {
  if (!secrets.anthropicKey) return toast('Stel eerst een Claude API-sleutel in (Instellingen).', true);
  busy.add(d.id); renderDocs();
  try {
    const bytes = new Uint8Array(await getFile(d));
    const r = await askClaude(d, bytes, extra);
    const now = Date.now();
    const summary = { samenvatting: r.samenvatting, prompt: extra, generatedAt: now, model: r.model };
    await putEnc(P.summary(d.id), summary);
    summaryCache.set(d.id, summary);
    busy.delete(d.id);
    await saveManifest((m) => {
      const x = m.docs.find((y) => y.id === d.id);
      if (x) x.ai = { inhoud: r.inhoud, uitleg: r.uitleg, kort: r.kort, prompt: extra, generatedAt: now };
    });
    toast(`Samenvatting klaar: ${d.title}`);
  } catch (e) {
    console.error(e);
    const why = e.status === 401 ? 'de Claude API-sleutel is ongeldig (zie Instellingen).'
      : e.status === 429 ? 'te veel verzoeken of tegoed op; probeer het later opnieuw.'
      : e.status === 400 && /credit|balance/i.test(e.message) ? 'onvoldoende API-tegoed op console.anthropic.com.'
      : e.message;
    toast(`Samenvatten mislukt (${d.title}): ${why}`, true);
  } finally {
    busy.delete(d.id); renderDocs();
  }
}

function refreshDialog(d) {
  d = manifest.docs.find((x) => x.id === d.id) || d;
  if (!secrets.anthropicKey) return toast('Stel eerst een Claude API-sleutel in (Instellingen).', true);
  const instr = el('textarea', { rows: '4', placeholder: 'Bijv. “Maak de samenvatting korter” of “Focus op de financiële gevolgen”' });
  instr.value = d.ai?.prompt || '';
  openModal({
    title: d.ai ? 'Samenvatting vernieuwen' : 'Samenvatting maken',
    body: [
      el('p', { class: 'hint' }, `Claude leest “${d.title}” opnieuw en maakt de inhoud, uitleg en samenvatting opnieuw. De huidige versie wordt vervangen.`),
      el('label', {}, 'Instructies voor de samenvatting (optioneel)', instr),
    ],
    actions: [
      el('button', { class: 'ghost', onclick: closeModal }, 'Annuleren'),
      el('button', { 'data-write': true, onclick: () => { closeModal(); summarize(d, instr.value.trim()); } },
        d.ai ? '↻ Opnieuw genereren' : 'Genereren'),
    ],
  });
  instr.focus();
}

// ---------- themes (per browser; not stored in the vault) ----------
const THEMES = [
  { id: 'calm', name: 'Kalm', desc: 'Rustig donkergrijs met een blauw accent' },
  { id: 'neon', name: 'Neon', desc: 'Donker met roze en paarse gloed' },
  { id: 'light', name: 'Licht', desc: 'Licht en zakelijk' },
];
const THEME_COLOR = { calm: '#17181b', neon: '#0b0910', light: '#f5f6f8' };
function applyTheme(id) {
  if (!THEMES.some((t) => t.id === id)) id = 'calm';
  document.documentElement.dataset.theme = id;
  $('meta[name=theme-color]')?.setAttribute('content', THEME_COLOR[id]);
  pref.set('theme', id);
  for (const b of $$('.theme-option')) b.classList.toggle('active', b.dataset.themeOption === id);
}
applyTheme(document.documentElement.dataset.theme || pref.get('theme', 'calm'));

function themePicker() {
  const current = document.documentElement.dataset.theme;
  return el('div', { class: 'theme-picker', role: 'radiogroup', 'aria-label': 'Weergave' },
    THEMES.map((t) => {
      const b = el('button', { type: 'button', class: 'theme-option' + (t.id === current ? ' active' : ''), role: 'radio',
                               onclick: () => { applyTheme(t.id); for (const x of $$('.theme-option')) x.setAttribute('aria-checked', String(x.dataset.themeOption === t.id)); } },
        el('span', { class: `swatch swatch-${t.id}`, 'aria-hidden': 'true' }, el('i'), el('i'), el('i')),
        el('span', { class: 'theme-text' }, el('b', {}, t.name), el('small', {}, t.desc)));
      b.dataset.themeOption = t.id;
      b.setAttribute('aria-checked', String(t.id === current));
      return b;
    }));
}

// ---------- settings ----------
for (const b of [$('#settings-btn'), ...$$('[data-open-settings]')]) b.addEventListener('click', openSettings);
function openSettings() {
  // Not type=password: browsers would then offer to save the key as the site's login password,
  // and fill it in on the login screen afterwards. The text is masked with CSS instead.
  const secretAttrs = { type: 'text', class: 'secret-input', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off',
                        'data-1p-ignore': true, 'data-lpignore': 'true', 'data-bwignore': true, 'data-form-type': 'other' };
  const ak = el('input', { ...secretAttrs, placeholder: secrets.anthropicKey ? 'Ingesteld ✓ (laat leeg om te behouden)' : 'sk-ant-…' });
  const gt = el('input', { ...secretAttrs, placeholder: secrets.githubToken ? 'Ingesteld ✓ (laat leeg om te behouden)' : 'github_pat_…' });
  const cal = el('input', { autocomplete: 'off', spellcheck: 'false', value: secrets.calendarId || '', placeholder: '…@group.calendar.google.com' });
  const save = el('button', {}, 'Opslaan');
  save.addEventListener('click', async () => {
    const calId = parseCalendarId(cal.value);
    const calChanged = calId !== (secrets.calendarId || '');
    // Nothing changed: only the look changed (already applied), so don't rewrite the stored keys.
    if (!ak.value.trim() && !gt.value.trim() && !calChanged) { closeModal(); return; }
    const next = { ...secrets };
    if (ak.value.trim()) next.anthropicKey = ak.value.trim();
    if (gt.value.trim()) next.githubToken = gt.value.trim();
    if (calChanged) { if (calId) next.calendarId = calId; else delete next.calendarId; }
    if (!next.githubToken) return toast('Een GitHub-token is nodig om iets op te slaan.', true);
    save.disabled = true; save.textContent = 'Controleren…';
    try {
      const r = await fetch(`https://api.github.com/repos/${REPO}`, { headers: { Authorization: `Bearer ${next.githubToken}` }, cache: 'no-store' });
      if (!r.ok) throw new Error('GitHub-token werkt niet (' + r.status + ').');
      const repo = await r.json();
      if (!repo.permissions?.push) throw new Error('GitHub-token heeft geen schrijfrechten op de repo.');
      await putBin(P.secrets, await encJson(next), await getSha(P.secrets, next.githubToken), next.githubToken);
      secrets = next;
      tokenBroken = false;
      updateWriteState(); renderDocs(); renderTodo();
      if (!$('#view-planning').hidden) renderPlanning();
      closeModal(); toast('Instellingen opgeslagen.');
    } catch (e) { toast(e.message, true); save.disabled = false; save.textContent = 'Opslaan'; }
  });
  openModal({
    title: 'Instellingen',
    body: [
      el('div', { class: 'field-label' }, 'Weergave'),
      themePicker(),
      el('p', { class: 'hint' }, 'Wordt direct toegepast en alleen in deze browser onthouden.'),
      el('div', { class: 'field-label', style: 'margin-top:.5rem' }, 'Sleutels'),
      el('label', {}, 'Claude API-sleutel', ak),
      el('p', { class: 'hint' }, 'Maak een sleutel op console.anthropic.com → API keys. Kosten gaan via het tegoed van dat account.'),
      el('label', {}, 'GitHub-token (fine-grained, alleen deze repo, Contents: read & write)', gt),
      el('p', { class: 'hint' }, 'Beide worden versleuteld met de inloggegevens opgeslagen, zodat iedereen die kan inloggen ze kan gebruiken.'),
      el('div', { class: 'field-label', style: 'margin-top:.5rem' }, 'Planning'),
      el('label', {}, 'Google Agenda-ID van “klussen Steef Michiel”', cal),
      el('p', { class: 'hint' }, 'Google Agenda op de computer → ⋮ naast de agenda → Instellingen en delen → Agenda integreren → Agenda-ID. ' +
        'Ook versleuteld opgeslagen. Om te wijzigen is de GitHub-token nodig.'),
    ],
    actions: [el('button', { class: 'ghost', onclick: closeModal }, 'Sluiten'), save],
  });
}

// ---------- planning (Google Agenda) ----------
// Shows only the shared calendar "klussen Steef Michiel" as Google's own embedded view. The embed
// shows events to whoever is signed in to Google in this browser with access to that calendar.
// The calendar id is stored encrypted in vault/secrets.bin, never in the (public) code.
const CAL_TZ = 'Europe/Amsterdam';
const CAL_MODES = ['MONTH', 'WEEK', 'AGENDA'];
let calMode = CAL_MODES.includes(pref.get('cal-mode')) ? pref.get('cal-mode') : 'MONTH';
let calSrc = '';
for (const b of $$('[data-calmode]')) {
  b.addEventListener('click', () => { calMode = b.dataset.calmode; pref.set('cal-mode', calMode); renderPlanning(); });
}

// Accepts the bare id, but also a pasted embed link or iCal address.
function parseCalendarId(v) {
  v = (v || '').trim();
  if (!/^https?:\/\//i.test(v)) return v;
  try {
    const u = new URL(v);
    const ical = u.pathname.match(/\/calendar\/ical\/([^/]+)\//);
    return decodeURIComponent(ical?.[1] || u.searchParams.get('src') || u.searchParams.get('cid') || '') || v;
  } catch { return v; }
}

function renderPlanning() {
  for (const b of $$('[data-calmode]')) b.classList.toggle('active', b.dataset.calmode === calMode);
  const wrap = $('#cal-wrap'), id = secrets.calendarId;
  $('#cal-hint').hidden = !id;
  if (!id) {
    calSrc = '';
    wrap.replaceChildren(el('div', { class: 'placeholder' },
      el('h2', { class: 'gradient-text' }, 'Planning'),
      el('p', { class: 'muted' }, 'Koppel eerst de Google Agenda “klussen Steef Michiel”: plak de agenda-ID in Instellingen.'),
      el('button', { onclick: openSettings }, 'Instellingen openen')));
    return;
  }
  const src = 'https://calendar.google.com/calendar/embed?' + new URLSearchParams({
    src: id, ctz: CAL_TZ, hl: 'nl', wkst: '2', mode: calMode,
    showTitle: '0', showPrint: '0', showTz: '0', showCalendars: '0',
  });
  if (src === calSrc) return;
  calSrc = src;
  wrap.replaceChildren(el('iframe', { class: 'cal-frame', src, title: 'Google Agenda: klussen Steef Michiel' }));
}

// Opens Google Calendar with the event already filled in; the user only has to click Save.
// The embedded calendar can't create events itself (Google only allows viewing there).
const ymd = (d) => `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}`;
const dayAfter = (iso) => { const d = new Date(iso + 'T12:00'); d.setDate(d.getDate() + 1); return d; };
// All-day: dates from `start` through `end` inclusive (Google's end date is exclusive).
const allDayDates = (start, end = start) => `${ymd(new Date(start + 'T12:00'))}/${ymd(dayAfter(end))}`;
// Timed: local times in CAL_TZ, e.g. 20270112T090000.
const timedDates = (date, from, to) => {
  const t = (hm) => date.replace(/-/g, '') + 'T' + hm.replace(':', '') + '00';
  return `${t(from)}/${t(to)}`;
};
function templateUrl({ title, dates, details, location }) {
  const p = new URLSearchParams({ action: 'TEMPLATE', text: title, ctz: CAL_TZ });
  if (dates) p.set('dates', dates);
  if (details) p.set('details', details);
  if (location) p.set('location', location);
  if (secrets.calendarId) p.set('src', secrets.calendarId);   // preselects the shared calendar where Google supports it
  return 'https://calendar.google.com/calendar/render?' + p;
}
function calendarUrl(i) {
  return templateUrl({
    title: i.title,
    dates: i.deadline ? allDayDates(i.deadline) : '',   // all-day event on the deadline
    details: ['To-do uit TweedeDijk', i.person && `Persoon: ${i.person}`, `Belangrijkheid: ${IMP[i.importance] || 'Normaal'}`]
      .filter(Boolean).join('\n'),
  });
}
// After an event was opened in Google, reload the embedded calendar when the user comes back.
let calRefreshPending = false;
function openInGoogle(url) {
  window.open(url, '_blank', 'noopener');
  calRefreshPending = true;
}
window.addEventListener('focus', () => {
  if (!calRefreshPending) return;
  calRefreshPending = false;
  calSrc = '';   // forces a fresh iframe
  if (!$('#view-planning').hidden) renderPlanning();
});
function addToCalendar(i) {
  openInGoogle(calendarUrl(i));
  toast(`Google Agenda is geopend. Kies agenda “klussen Steef Michiel”${i.deadline ? '' : ' en een datum'} en klik op Opslaan.`);
  if (canWrite()) saveTodo((t) => { const x = t.items.find((y) => y.id === i.id); if (x) x.agenda = Date.now(); });
}

// ----- "+ Inplannen": a small form that hands the event to Google Calendar -----
const isoDay = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
$('#cal-new').addEventListener('click', () => {
  const title = el('input', { placeholder: 'Bijv. Dakgoot repareren', maxlength: '200' });
  const date = el('input', { type: 'date', value: isoDay(new Date()) });
  const allDay = el('input', { type: 'checkbox' });
  const endDate = el('input', { type: 'date' });
  const from = el('input', { type: 'time', value: '09:00', step: '900' });
  const to = el('input', { type: 'time', value: '10:00', step: '900' });
  const location = el('input', { placeholder: 'Optioneel' });
  const details = el('textarea', { rows: '3', placeholder: 'Optioneel: wat moet er gebeuren, wat meenemen…' });
  const timeRow = el('div', { class: 'form-row' }, el('label', {}, 'Van', from), el('label', {}, 'Tot', to));
  const endRow = el('label', {}, 'Tot en met (optioneel, voor meerdere dagen)', endDate);
  const sync = () => { timeRow.hidden = allDay.checked; endRow.hidden = !allDay.checked; };
  allDay.addEventListener('change', sync); sync();
  // Keep the duration when the start time moves.
  let prevFrom = from.value;
  from.addEventListener('change', () => {
    const mins = (hm) => { const [h, m] = hm.split(':').map(Number); return h * 60 + m; };
    if (from.value && prevFrom && to.value) {
      const end = Math.min(23 * 60 + 45, mins(to.value) + mins(from.value) - mins(prevFrom));
      to.value = `${String(Math.floor(end / 60)).padStart(2, '0')}:${String(end % 60).padStart(2, '0')}`;
    }
    prevFrom = from.value;
  });
  const go = el('button', {}, 'Openen in Google Agenda');
  go.addEventListener('click', () => {
    const t = title.value.trim();
    if (!t) { title.focus(); return toast('Geef de afspraak een titel.', true); }
    if (!date.value) { date.focus(); return toast('Kies een datum.', true); }
    let dates;
    if (allDay.checked) {
      if (endDate.value && endDate.value < date.value) return toast('De einddatum ligt vóór de begindatum.', true);
      dates = allDayDates(date.value, endDate.value || date.value);
    } else {
      if (!from.value || !to.value) return toast('Vul een begin- en eindtijd in.', true);
      if (to.value <= from.value) return toast('De eindtijd moet na de begintijd liggen.', true);
      dates = timedDates(date.value, from.value, to.value);
    }
    openInGoogle(templateUrl({ title: t, dates, details: details.value.trim(), location: location.value.trim() }));
    closeModal();
    toast('Google Agenda is geopend. Controleer dat “klussen Steef Michiel” is gekozen en klik op Opslaan.');
  });
  title.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); go.click(); } });
  openModal({
    title: 'Afspraak inplannen',
    body: [
      el('label', {}, 'Wat', title),
      el('div', { class: 'form-row' }, el('label', {}, 'Datum', date),
        el('label', { class: 'check form-check' }, allDay, 'Hele dag')),
      timeRow, endRow,
      el('label', {}, 'Locatie', location),
      el('label', {}, 'Omschrijving', details),
      el('p', { class: 'hint' }, 'Google Agenda opent met alles ingevuld; jij klikt daar op Opslaan. ' +
        'Kom je daarna terug naar dit tabblad, dan wordt de agenda hier ververst.'),
    ],
    actions: [el('button', { class: 'ghost', onclick: closeModal }, 'Annuleren'), go],
  });
  title.focus();
});

// ---------- to-do ----------
const DAY = 86400000;
const today = () => { const d = new Date(); d.setHours(0, 0, 0, 0); return d; };
const daysLeft = (s) => Math.round((new Date(s + 'T00:00') - today()) / DAY);
const IMP = { 3: 'Hoog', 2: 'Normaal', 1: 'Laag' };

$('#todo-sort').value = pref.get('todo-sort', 'urgency');
$('#todo-show-done').checked = pref.get('todo-done', '0') === '1';
$('#todo-sort').addEventListener('change', (e) => { pref.set('todo-sort', e.target.value); renderTodo(); });
$('#todo-filter').addEventListener('change', (e) => { pref.set('todo-person', e.target.value); renderTodo(); });
$('#todo-show-done').addEventListener('change', (e) => { pref.set('todo-done', e.target.checked ? '1' : '0'); renderTodo(); });

function fillSelect(sel, first, value) {
  sel.replaceChildren(first, ...todo.persons.map((p) => el('option', { value: p }, p)));
  sel.value = [...sel.options].some((o) => o.value === value) ? value : first.value;
}

function renderTodo() {
  fillSelect($('#todo-person'), el('option', { value: '' }, 'Niemand'), $('#todo-person').value);
  fillSelect($('#todo-filter'), el('option', { value: '*' }, 'Iedereen'), pref.get('todo-person', '*'));
  const who = $('#todo-filter').value, showDone = $('#todo-show-done').checked, sort = $('#todo-sort').value;
  const dl = (i) => (i.deadline ? new Date(i.deadline + 'T00:00').getTime() : Infinity);
  const items = todo.items
    .filter((i) => (who === '*' || i.person === who) && (showDone || !i.done))
    .sort((a, b) => (a.done - b.done)
      || (sort === 'importance' ? (b.importance - a.importance) || (dl(a) - dl(b)) : (dl(a) - dl(b)) || (b.importance - a.importance))
      || (a.created - b.created));
  $('#todo-list').replaceChildren(...items.map(todoItem));
  $('#todo-empty').hidden = items.length > 0;
  updateWriteState($('#view-todo'));
}

function todoItem(i) {
  const meta = [];
  if (i.person) meta.push(el('span', { class: 'pill' }, '👤 ' + i.person));
  if (i.deadline) {
    const n = daysLeft(i.deadline);
    const when = n < 0 ? `${-n} dag${n === -1 ? '' : 'en'} te laat` : n === 0 ? 'vandaag' : n === 1 ? 'morgen' : `over ${n} dagen`;
    const cls = i.done ? 'pill' : n < 0 ? 'pill overdue' : n <= 3 ? 'pill soon' : 'pill';
    meta.push(el('span', { class: cls }, `📅 ${new Date(i.deadline + 'T00:00').toLocaleDateString('nl-NL', { day: 'numeric', month: 'short' })} · ${when}`));
  }
  meta.push(el('span', { class: 'pill' }, IMP[i.importance] || 'Normaal'));
  const cb = el('input', { type: 'checkbox', checked: i.done, 'data-write': true, 'aria-label': 'Afgerond',
    onchange: (e) => { const done = e.target.checked; saveTodo((t) => { const x = t.items.find((y) => y.id === i.id); if (x) x.done = done; }); } });
  return el('li', { class: `todo-item imp-${i.importance}${i.done ? ' done' : ''}` },
    cb,
    el('div', {}, el('div', { class: 't-title' }, i.title), el('div', { class: 't-meta' }, meta)),
    el('div', { class: 'actions' },
      el('button', { class: 'ghost small' + (i.agenda ? ' in-cal' : ''), onclick: () => addToCalendar(i),
        title: i.agenda ? `Op ${fmtDateTime(i.agenda)} naar Google Agenda gestuurd. Klik om nog eens toe te voegen.` : 'Toevoegen aan Google Agenda' },
        i.agenda ? '📅 ✓ Agenda' : '📅 Agenda'),
      el('button', { class: 'ghost small', 'data-write': true, onclick: () => editTodo(i) }, 'Bewerk'),
      el('button', { class: 'danger small', 'data-write': true, onclick: () => {
        if (confirm(`“${i.title}” verwijderen?`)) saveTodo((t) => { t.items = t.items.filter((y) => y.id !== i.id); });
      } }, '✕')));
}

$('#todo-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const item = {
    id: uid(), title: $('#todo-title').value.trim(), person: $('#todo-person').value,
    deadline: $('#todo-deadline').value, importance: Number($('#todo-importance').value),
    done: false, created: Date.now(),
  };
  if (!item.title) return;
  $('#todo-title').value = ''; $('#todo-deadline').value = '';
  saveTodo((t) => { if (!t.items.some((x) => x.id === item.id)) t.items.push(item); });
});

function editTodo(i) {
  const title = el('input', { value: i.title });
  const person = personSelect('edit-person', true, 'Niemand', i.person);
  const deadline = el('input', { type: 'date', value: i.deadline || '' });
  const imp = el('select', {}, [3, 2, 1].map((v) => el('option', { value: String(v), selected: v === i.importance }, IMP[v])));
  openModal({
    title: 'Taak bewerken',
    body: [el('label', {}, 'Taak', title), el('label', {}, 'Persoon', person),
           el('label', {}, 'Deadline', deadline), el('label', {}, 'Belangrijkheid', imp)],
    actions: [
      el('button', { class: 'ghost', onclick: closeModal }, 'Annuleren'),
      el('button', { 'data-write': true, onclick: () => {
        const v = { title: title.value.trim() || i.title, person: person.value, deadline: deadline.value, importance: Number(imp.value) };
        closeModal();
        saveTodo((t) => { const x = t.items.find((y) => y.id === i.id); if (x) Object.assign(x, v); });
      } }, 'Opslaan'),
    ],
  });
}

$('#manage-persons').addEventListener('click', personsDialog);
function personsDialog() {
  const name = el('input', { placeholder: 'Naam' });
  const add = el('button', { 'data-write': true }, 'Toevoegen');
  const chips = el('div', { class: 'person-chips' });
  const draw = () => {
    chips.replaceChildren(...todo.persons.map((p) => el('span', {}, p,
      el('button', { 'data-write': true, 'aria-label': `${p} verwijderen`, onclick: () => {
        if (!confirm(`${p} verwijderen? Taken van ${p} blijven bestaan.`)) return;
        saveTodo((t) => { t.persons = t.persons.filter((x) => x !== p); }).then(draw);
        draw();
      } }, '✕'))));
    if (!todo.persons.length) chips.append(el('span', { class: 'muted', style: 'border:0;background:none;padding:0' }, 'Nog geen personen.'));
    updateWriteState(modal);
  };
  const doAdd = () => {
    const n = name.value.trim(); if (!n) return;
    if (todo.persons.includes(n)) return toast(`${n} bestaat al.`, true);
    name.value = '';
    saveTodo((t) => { if (!t.persons.includes(n)) t.persons.push(n); t.persons.sort((a, b) => a.localeCompare(b, 'nl')); }).then(draw);
    draw();
  };
  add.addEventListener('click', doAdd);
  name.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); doAdd(); } });
  openModal({
    title: 'Personen',
    body: [el('div', { class: 'row' }, name, add), chips,
           el('p', { class: 'hint' }, 'Personen kun je aan taken koppelen en als afzender van notities kiezen.')],
    actions: [el('button', { onclick: closeModal }, 'Klaar')],
  });
  draw();
}

resumeSession();
