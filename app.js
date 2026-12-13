"use strict";

/* PrivateNotepad v3 — zero-knowledge notepad frontend.
 *
 * All crypto happens HERE, in the browser, via WebCrypto (AES-256-GCM).
 * The server (api.php) only ever sees opaque base64 ciphertext blobs:
 *   - note blob:             AES-GCM( {t: title, c: content, cr, up} )
 *   - folder metadata blob:  AES-GCM( {n: name, cr} )
 *   - "index" blob:          an optional encrypted DISPLAY CACHE (titles and
 *                            folder names) so the tree renders without
 *                            decrypting every note.
 * The server's file listing is the structural truth: if the index cache is
 * lost or desyncs, it is rebuilt from the listing (ensureIndex/rebuildIndex),
 * so nothing is ever unrecoverable. Folder names exist ONLY inside encrypted
 * metadata blobs — the server never learns them.
 *
 * The master key and the pseudonymous user id live in localStorage and are
 * never stored server-side. v2 note blobs ({title, content}) are still read
 * and migrated transparently (parseNote).
 *
 * v3 over v2: folders (one level), move, verify-note, rebuild-view, light/
 * dark themes, autosave, search, explicit admin registration + purge (typed
 * confirmation, audit-logged server-side), per-user quota, and whole-notebook
 * encrypted backup (.npnb) in addition to identity export (.npid).
 *
 * Identity management: the row of buttons below the note editor carries the
 * export/import actions, Delete Identity (this browser only; refused for the
 * administrator) and — administrator only — Purge All. The left-panel copies
 * of these buttons were removed; the nav panel is notes-and-folders only.
 * A browser with no saved identity — first visit, purge/re-init wipe, or
 * after Delete Identity — passes a gate: create a new identity, or import
 * one permanently (localStorage) or for this session only (memory; gone when
 * the tab closes).
 *
 * A returning browser also checks two server-side markers shipped with every
 * tree response: the purge counter (data/purge.epoch) and the data-directory
 * generation token (data/server.id). If the admin purged since this browser's
 * last visit — or the whole data directory was deleted and recreated (a manual
 * reset takes purge.epoch with it, which is why the token exists) — the stale
 * local identity is wiped and the app starts over as a brand-new visitor
 * (detectPurgeReset()).
 *
 * Code layout note: the storage/crypto core (api, uploadNote, rebuildIndex,
 * collectNotebookPayload, restoreNotebookPayload, …) is deliberately DOM-free
 * so it can be integration-tested under Node; UI wiring lives in wireEvents/
 * wireDialogs/init and only runs in a browser.
 */

/* ---------- constants ---------- */

const LS_UID = 'privateNotepad_uid';
const LS_KEY = 'privateNotepad_key';
const LS_THEME = 'privateNotepad_theme';
const LS_NICK  = 'privateNotepad_nick';
const LS_NICK_ASKED = 'privateNotepad_nickAsked';
const LS_PURGE_SEEN = 'privateNotepad_purgeSeen';   // last server purge epoch this browser saw
const LS_SERVER_ID = 'privateNotepad_serverId';     // data-dir generation token this browser last saw
let API = 'api.php';                 // see setApiBase() (integration-test hook)

const ID_MAGIC = 'PrivateNotepad-identity';   // .npid — identity only
const NB_MAGIC = 'PrivateNotepad-notebook';   // .npnb — identity + all notes
const FILE_VER = 1;
const PBKDF2_ITER = 250000;          // stretching export passphrases
const MIN_PASS_LEN = 8;
const AUTOSAVE_MS = 1500;
const FALLBACK_QUOTA = 50 * 1024 * 1024;
const ID_RE = /^[a-f0-9]{16}$/;

const state = {
    uid: null,
    key: null,                        // Uint8Array(32), never leaves the browser
    isNew: false,
    sessionOnly: false,               // identity lives in memory only (session import)
    nick: '',                         // local-only; travels inside encrypted exports
    tree: { notes: [], dirs: [] },    // structural truth, from GET tree
    purgeEpoch: 0,                    // server-wide purge counter, from GET tree
    serverId: '',                     // data-dir generation token, from GET tree
    index: { v: 3, notes: {}, dirs: {} }, // display cache: notes{nid:{t,up,d}}, dirs{did:{n}}
    current: null,                    // { nid, dir, created } of the open note
    dirty: false,
    selected: null,                   // { type:'note'|'dir', id, dir }
    expanded: new Set(),              // open folder ids (session only)
    admin: { registered: false, isMine: false },
    quota: { used: 0, limit: FALLBACK_QUOTA },
    plaintext: new Map(),             // nid -> content; session-only content-search cache
    plaintextReady: false,
    searchQuery: '',
    searchContent: false,
    autosaveTimer: null,
    lastStatus: { msg: '', cls: '' },
};

/* ---------- tiny helpers ---------- */

function domReady() { return typeof document !== 'undefined'; }
function $(id) { return document.getElementById(id); }

function bytesToB64(bytes) {
    if (bytes instanceof ArrayBuffer) bytes = new Uint8Array(bytes);
    let bin = '';
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin);
}

function b64ToBytes(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
}

function randomHex(byteLen) {
    const b = crypto.getRandomValues(new Uint8Array(byteLen));
    return [...b].map(x => x.toString(16).padStart(2, '0')).join('');
}

function setStatus(msg, cls) {
    state.lastStatus = { msg: msg || '', cls: cls || '' };
    if (domReady()) {
        const el = $('status');
        if (el) { el.textContent = msg || ''; el.className = cls || ''; }
    }
}

async function sha256Hex(bytes) {
    const d = await crypto.subtle.digest('SHA-256', bytes);
    return [...new Uint8Array(d)].map(x => x.toString(16).padStart(2, '0')).join('');
}

function fmtBytes(n) {
    if (n < 1024) return n + ' B';
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
    return (n / (1024 * 1024)).toFixed(1) + ' MB';
}

function fmtAge(iso) {
    if (!iso) return '';
    const t = Date.parse(iso);
    if (isNaN(t)) return '';
    const s = Math.max(0, (Date.now() - t) / 1000);
    if (s < 60) return 'now';
    if (s < 3600) return Math.floor(s / 60) + 'm';
    if (s < 86400) return Math.floor(s / 3600) + 'h';
    if (s < 7 * 86400) return Math.floor(s / 86400) + 'd';
    return new Date(t).toLocaleDateString();
}

function downloadFile(filename, text) {
    const blob = new Blob([text], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
}

/* ---------- crypto (WebCrypto, AES-256-GCM) ---------- */

async function importKey(keyBytes) {
    return crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

/* Returns base64 of  iv(12) || ciphertext+tag */
async function encString(keyBytes, str) {
    const key = await importKey(keyBytes);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(str));
    const out = new Uint8Array(iv.length + ct.byteLength);
    out.set(iv, 0);
    out.set(new Uint8Array(ct), iv.length);
    return bytesToB64(out);
}

async function decString(keyBytes, b64) {
    const key = await importKey(keyBytes);
    const raw = b64ToBytes(b64);
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12) }, key, raw.slice(12));
    return new TextDecoder().decode(pt);
}

async function deriveWrapKey(pass, saltB64, iters, usages) {
    const base = await crypto.subtle.importKey(
        'raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt: b64ToBytes(saltB64), iterations: iters, hash: 'SHA-256' },
        base,
        { name: 'AES-GCM', length: 256 },
        false,
        usages
    );
}

/* Generic passphrase-sealed file, used by both .npid and .npnb:
 * { magic, v, kdf, iter, salt(b64), iv(b64), ct(b64 of JSON) }
 * A wrong passphrase fails the GCM tag, so mistakes are detected, never
 * silently accepted. */
async function sealFile(magic, plainObj, pass) {
    const salt = bytesToB64(crypto.getRandomValues(new Uint8Array(16)));
    const wrap = await deriveWrapKey(pass, salt, PBKDF2_ITER, ['encrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv }, wrap, new TextEncoder().encode(JSON.stringify(plainObj)));
    return {
        magic, v: FILE_VER,
        kdf: 'PBKDF2-SHA256', iter: PBKDF2_ITER,
        salt, iv: bytesToB64(iv), ct: bytesToB64(ct),
    };
}

async function openFile(fileObj, pass, magic) {
    let obj = fileObj;
    if (obj && typeof obj.text === 'function') {          // a File
        try { obj = JSON.parse(await obj.text()); }
        catch { throw new Error('that is not a valid file'); }
    }
    if (!obj || obj.magic !== magic || obj.v !== FILE_VER) {
        throw new Error('unrecognised file (wrong type or version)');
    }
    for (const f of ['salt', 'iv', 'ct']) {
        if (typeof obj[f] !== 'string') throw new Error('malformed file');
    }
    const wrap = await deriveWrapKey(pass, obj.salt, obj.iter || PBKDF2_ITER, ['decrypt']);
    let payload;
    try {
        const pt = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: b64ToBytes(obj.iv) }, wrap, b64ToBytes(obj.ct));
        payload = JSON.parse(new TextDecoder().decode(pt));
    } catch { throw new Error('wrong passphrase (or the file is damaged)'); }
    if (!payload || typeof payload !== 'object') throw new Error('malformed payload');
    return payload;
}

/* ---------- note format (v3, with transparent v2 migration) ---------- */

function parseNote(obj) {
    if (!obj || typeof obj !== 'object') return null;
    if (typeof obj.t === 'string') {                       // v3 blob
        return {
            t: obj.t,
            c: typeof obj.c === 'string' ? obj.c : '',
            cr: obj.cr || obj.up || new Date().toISOString(),
            up: obj.up || new Date().toISOString(),
        };
    }
    if (typeof obj.title === 'string') {                   // v2 blob: {title, content}
        return {
            t: obj.title,
            c: typeof obj.content === 'string' ? obj.content : '',
            cr: new Date().toISOString(),
            up: new Date().toISOString(),
        };
    }
    return null;
}

/* ---------- API client ---------- */

/* Integration-test hook: point the client at another server. The UI never
 * calls this — in the browser the API is same-origin. */
function setApiBase(url) { API = url; }

async function api(method, params, body) {
    const qs = new URLSearchParams({ ...params, uid: state.uid });
    const res = await fetch(API + '?' + qs.toString(), {
        method,
        headers: body ? { 'Content-Type': 'application/json' } : undefined,
        body: body ? JSON.stringify(body) : undefined,
    });
    const json = await res.json().catch(() => ({ ok: false, error: 'Bad server response (HTTP ' + res.status + ')' }));
    if (!json.ok) throw new Error(json.error || ('HTTP ' + res.status));
    return json;
}

/* ---------- identity ----------
 * New visitor  -> generate a random 256-bit master key + random 16-hex user id
 *                 in the browser. The server learns of the id only when the
 *                 first blob is stored under it.
 * Returning    -> load both from localStorage.
 */

function loadIdentity() {
    let uid = null, keyB64 = null, nick = '';
    try {
        uid = localStorage.getItem(LS_UID); keyB64 = localStorage.getItem(LS_KEY);
        nick = localStorage.getItem(LS_NICK) || '';
    } catch { /* private mode */ }
    let key = null;
    try { if (keyB64) key = b64ToBytes(keyB64); } catch { key = null; }
    if (!uid || !ID_RE.test(uid) || !key || key.length !== 32) {
        uid = randomHex(8);
        key = crypto.getRandomValues(new Uint8Array(32));
        try { localStorage.setItem(LS_UID, uid); localStorage.setItem(LS_KEY, bytesToB64(key)); } catch { /* ignore */ }
        return { uid, key, isNew: true, nick };
    }
    return { uid, key, isNew: false, nick };
}

/* ---------- server-reset detection ----------
 * Two ways a browser's stored identity can end up pointing at data that no
 * longer exists. Both are checked on every start, guarded by an empty tree
 * (so a stale marker can never destroy a key that still has notes behind it)
 * and never applied to the administrator:
 *
 *  1. purge epoch (data/purge.epoch) — the server advances it on every admin
 *     purge; a browser that recorded a LOWER value knows it was purged.
 *  2. generation token (data/server.id) — the server creates it once per data
 *     directory. Deleting ./data by hand also deletes purge.epoch, so the
 *     epoch alone cannot catch it — but the recreated directory ships a NEW
 *     token, so a browser that remembers a different one knows the whole
 *     store vanished. Browsers upgrading from the epoch-only build have no
 *     token recorded yet; for them a remembered epoch plus an empty tree is
 *     treated as the same signal (an empty tree means no notes were lost, so
 *     at worst it is one harmless identity reshuffle, once).
 *
 * Either way: wipe the stale identity (id, key, nickname) and boot as a
 * brand-new visitor — welcome note, nickname prompt and all.
 * Returns '' (no reset), 'purge' or 'reinit'. */
function detectPurgeReset() {
    let seen = null;
    try {
        const raw = localStorage.getItem(LS_PURGE_SEEN);
        if (raw !== null && raw !== '') {
            const n = parseInt(raw, 10);
            if (Number.isFinite(n) && n >= 0) seen = n;
        }
    } catch { /* private mode */ }
    let savedSrv = null;
    try {
        const raw = localStorage.getItem(LS_SERVER_ID);
        if (raw) savedSrv = raw;
    } catch { /* private mode */ }
    const empty = state.tree.notes.length === 0 && state.tree.dirs.length === 0;
    let reason = '';
    if (empty && !state.admin.isMine) {
        if (seen !== null && seen < state.purgeEpoch) reason = 'purge';
        else if (savedSrv !== null && state.serverId !== '' && savedSrv !== state.serverId) reason = 'reinit';
        else if (savedSrv === null && seen !== null && state.serverId !== '') reason = 'reinit';
    }
    if (reason !== '') {
        for (const k of [LS_UID, LS_KEY, LS_NICK, LS_NICK_ASKED]) {
            try { localStorage.removeItem(k); } catch { /* ignore */ }
        }
        const fresh = loadIdentity();                 // brand-new uid + key
        state.uid = fresh.uid;
        state.key = fresh.key;
        state.isNew = true;
        state.nick = '';
    }
    try { localStorage.setItem(LS_PURGE_SEEN, String(state.purgeEpoch)); } catch { /* ignore */ }
    if (state.serverId !== '') {
        try { localStorage.setItem(LS_SERVER_ID, state.serverId); } catch { /* ignore */ }
    }
    return reason;
}

/* ---------- index cache (display only — the server listing is truth) ---------- */

async function fetchIndexBlob() {
    try {
        const j = await api('GET', { action: 'index' });
        if (!j.data) return null;
        const idx = JSON.parse(await decString(state.key, j.data));
        if (idx && idx.v === 3 && idx.notes && typeof idx.notes === 'object'
            && idx.dirs && typeof idx.dirs === 'object') return idx;
        return null;                                    // v1/v2 index or junk -> rebuild
    } catch { return null; }
}

async function saveIndexCache() {
    state.index.v = 3;
    const blob = await encString(state.key, JSON.stringify(state.index));
    await api('POST', { action: 'index' }, { data: blob });
}

function indexMatchesTree(idx) {
    const treeDirs = new Set(state.tree.dirs.map(d => d.id));
    const idxDirs = new Set(Object.keys(idx.dirs));
    if (treeDirs.size !== idxDirs.size) return false;
    for (const id of treeDirs) if (!idxDirs.has(id)) return false;

    const treeNotes = new Set(state.tree.notes);
    for (const d of state.tree.dirs) for (const nid of d.notes) treeNotes.add(nid);
    const idxNotes = new Set(Object.keys(idx.notes));
    if (treeNotes.size !== idxNotes.size) return false;
    for (const nid of treeNotes) if (!idxNotes.has(nid)) return false;

    for (const nid of state.tree.notes) if ((idx.notes[nid].d || '') !== '') return false;
    for (const d of state.tree.dirs) {
        for (const nid of d.notes) if (idx.notes[nid].d !== d.id) return false;
    }
    return true;
}

/* Rebuild the cache from the server listing: decrypt each folder's tiny meta
 * blob and each note blob (to lift title/updated). Expensive by design — it
 * runs only on first use, after a cache loss, or on an explicit Rebuild. */
async function rebuildIndex() {
    setStatus('Rebuilding view — decrypting titles from the server…');
    const idx = { v: 3, notes: {}, dirs: {} };
    let failed = 0;
    const noteStub = async (nid, dir) => {
        try {
            const j = await api('GET', { action: 'note', id: nid, dir: dir || '' });
            const n = parseNote(JSON.parse(await decString(state.key, j.data)));
            if (!n) { failed++; return { t: '(unreadable)', up: '', d: dir || '' }; }
            return { t: n.t || 'Untitled', up: n.up, d: dir || '' };
        } catch { failed++; return { t: '(unreadable)', up: '', d: dir || '' }; }
    };
    for (const d of state.tree.dirs) {
        try {
            const j = await api('GET', { action: 'dir', id: d.id });
            const meta = JSON.parse(await decString(state.key, j.data));
            idx.dirs[d.id] = { n: (typeof meta.n === 'string' && meta.n) || '(unnamed folder)' };
        } catch { failed++; idx.dirs[d.id] = { n: '(unreadable)' }; }
        for (const nid of d.notes) idx.notes[nid] = await noteStub(nid, d.id);
    }
    for (const nid of state.tree.notes) idx.notes[nid] = await noteStub(nid, '');
    state.index = idx;
    try { await saveIndexCache(); }
    catch (e) { setStatus('View rebuilt, but the cache could not be saved: ' + e.message, 'warn'); }
    return failed;
}

async function ensureIndex(forceRebuild = false) {
    let idx = forceRebuild ? null : await fetchIndexBlob();
    if (idx && !indexMatchesTree(idx)) idx = null;     // desynced cache -> rebuild
    if (idx) { state.index = idx; return 0; }
    return await rebuildIndex();
}

/* ---------- tree model helpers ---------- */

function indexNote(nid) { return state.index.notes[nid] || { t: 'Untitled', up: '', d: '' }; }
function dirName(did) { return (state.index.dirs[did] && state.index.dirs[did].n) || '(unnamed folder)'; }

function allNoteIds() {
    const out = state.tree.notes.map(nid => ({ nid, dir: '' }));
    for (const d of state.tree.dirs) for (const nid of d.notes) out.push({ nid, dir: d.id });
    return out;
}

function sortedNoteIds(nids) {
    return [...nids].sort((a, b) => {
        const ua = indexNote(a).up || '', ub = indexNote(b).up || '';
        if (ua !== ub) return ua < ub ? 1 : -1;
        return indexNote(a).t.localeCompare(indexNote(b).t);
    });
}

function isDirSelected(did) {
    return !!(state.selected && state.selected.type === 'dir' && state.selected.id === did);
}

function isCurrentNote(nid, dir) {
    return !!(state.current && state.current.nid === nid && (state.current.dir || '') === (dir || ''));
}

function noteTarget() {
    const sel = state.selected;
    if (sel && sel.type === 'note') return { nid: sel.id, dir: sel.dir || '' };
    if (state.current && state.current.nid) return { nid: state.current.nid, dir: state.current.dir || '' };
    return null;
}

/* ---------- tree rendering ---------- */

const SVG_OPEN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">';
const ICONS = {
    chev: SVG_OPEN + '<path d="M9 6l6 6-6 6"/></svg>',
    file: SVG_OPEN + '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5z"/><path d="M14 3v5h5"/></svg>',
    folder: SVG_OPEN + '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/></svg>',
    pencil: SVG_OPEN + '<path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg>',
    trash: SVG_OPEN + '<path d="M4 7h16"/><path d="M9 7V5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/><path d="M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12"/></svg>',
};
const SUN_SVG = SVG_OPEN + '<circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="M4.93 4.93l1.41 1.41"/><path d="M17.66 17.66l1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="M4.93 19.07l1.41-1.41"/><path d="M17.66 6.34l1.41-1.41"/></svg>';
const MOON_SVG = SVG_OPEN + '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';

function iconSpan(cls, svg) {
    const s = document.createElement('span');
    s.className = cls;
    s.innerHTML = svg;                 // constant SVG strings only — never user data
    return s;
}

function dirRow(d) {
    const row = document.createElement('div');
    row.className = 'trow dir' + (state.expanded.has(d.id) ? ' open' : '') + (isDirSelected(d.id) ? ' selected' : '');
    row.setAttribute('role', 'treeitem');
    row.tabIndex = 0;
    row.appendChild(iconSpan('chev', ICONS.chev));
    row.appendChild(iconSpan('tic', ICONS.folder));
    const name = document.createElement('span');
    name.className = 'tname';
    name.textContent = dirName(d.id);
    name.title = dirName(d.id) + ' — ' + d.notes.length + ' note(s)';
    row.appendChild(name);

    const acts = document.createElement('span');
    acts.className = 'tacts';
    const ren = document.createElement('button');
    ren.className = 'iconbtn';
    ren.title = 'Rename folder';
    ren.setAttribute('aria-label', 'Rename folder');
    ren.innerHTML = ICONS.pencil;
    ren.addEventListener('click', e => { e.stopPropagation(); renameDir(d.id); });
    const del = document.createElement('button');
    del.className = 'iconbtn';
    del.title = 'Delete folder';
    del.setAttribute('aria-label', 'Delete folder');
    del.innerHTML = ICONS.trash;
    del.addEventListener('click', e => { e.stopPropagation(); deleteDir(d.id); });
    acts.appendChild(ren);
    acts.appendChild(del);
    row.appendChild(acts);

    const toggle = () => {
        state.selected = { type: 'dir', id: d.id };
        if (state.expanded.has(d.id)) state.expanded.delete(d.id);
        else state.expanded.add(d.id);
        renderTree();
    };
    row.addEventListener('click', toggle);
    row.addEventListener('keydown', e => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); }
    });
    return row;
}

function noteRow(nid, dir, extraDirLabel) {
    const row = document.createElement('div');
    row.className = 'trow note' + (dir ? ' child' : '') + (isCurrentNote(nid, dir) ? ' selected' : '');
    row.setAttribute('role', 'treeitem');
    row.tabIndex = 0;
    row.appendChild(iconSpan('tic', ICONS.file));
    const name = document.createElement('span');
    name.className = 'tname';
    name.textContent = indexNote(nid).t || 'Untitled';
    if (extraDirLabel) {
        const dd = document.createElement('span');
        dd.className = 'tsearchdir';
        dd.textContent = ' · in ' + extraDirLabel;
        name.appendChild(dd);
    }
    row.appendChild(name);
    const age = document.createElement('span');
    age.className = 'tage';
    age.textContent = fmtAge(indexNote(nid).up);
    row.appendChild(age);

    const open = () => openNote(nid, dir);
    row.addEventListener('click', open);
    row.addEventListener('keydown', e => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open(); }
    });
    return row;
}

function renderTree() {
    const box = $('tree');
    box.innerHTML = '';
    if (state.searchQuery) { renderSearchResults(box); updateToolbar(); return; }

    if (state.tree.notes.length === 0 && state.tree.dirs.length === 0) {
        const p = document.createElement('div');
        p.className = 'tremsg';
        p.textContent = 'No notes yet — create one with the button above.';
        box.appendChild(p);
        updateToolbar();
        return;
    }
    const dirs = [...state.tree.dirs].sort((a, b) => dirName(a.id).localeCompare(dirName(b.id)));
    for (const d of dirs) {
        box.appendChild(dirRow(d));
        if (state.expanded.has(d.id)) {
            for (const nid of sortedNoteIds(d.notes)) box.appendChild(noteRow(nid, d.id));
        }
    }
    for (const nid of sortedNoteIds(state.tree.notes)) box.appendChild(noteRow(nid, ''));
    updateToolbar();
}

function updateToolbar() {
    $('btnDelNote').disabled = !noteTarget();
    $('btnDelDir').disabled = !(state.selected && state.selected.type === 'dir');
    $('btnVerify').disabled = !(state.current && state.current.nid);
}

/* ---------- editor ---------- */

function updateSaveState() {
    const el = $('savestate');
    /* No Save button: autosave stores the note; this line is the feedback. */
    if (!state.current) { el.textContent = ''; return; }
    if (state.dirty) { el.textContent = '● unsaved changes'; el.className = 'dirty'; }
    else { el.textContent = 'saved ✓'; el.className = 'saved'; }
}

function showEditor() { $('welcome').hidden = true; $('editor').hidden = false; }

function showWelcome() {
    $('editor').hidden = true;
    $('welcome').hidden = false;
    renderIdStatus();
}

function populateMoveSelect(currentDir) {
    const sel = $('moveto');
    sel.innerHTML = '';
    const optRoot = document.createElement('option');
    optRoot.value = '';
    optRoot.textContent = '(top level)';
    sel.appendChild(optRoot);
    const dirs = [...state.tree.dirs].sort((a, b) => dirName(a.id).localeCompare(dirName(b.id)));
    for (const d of dirs) {
        const o = document.createElement('option');
        o.value = d.id;
        o.textContent = dirName(d.id);
        sel.appendChild(o);
    }
    sel.value = currentDir || '';
    sel.disabled = !(state.current && state.current.nid);
}

function refreshCurrentMeta() {
    if (!state.current) return;
    $('whereami').textContent = state.current.dir ? 'folder “' + dirName(state.current.dir) + '”' : 'top level';
    populateMoveSelect(state.current.dir);
}

async function openNote(nid, dir) {
    dir = dir || '';
    if (state.dirty) await saveNote(true);              // never lose edits on a switch
    try {
        setStatus('Decrypting…');
        const j = await api('GET', { action: 'note', id: nid, dir });
        const n = parseNote(JSON.parse(await decString(state.key, j.data)));
        if (!n) { setStatus('That note is in an unrecognised format.', 'err'); return; }
        state.current = { nid, dir, created: n.cr };
        state.plaintext.set(nid, n.c);
        $('title').value = n.t;
        $('content').value = n.c;
        state.dirty = false;
        updateSaveState();
        refreshCurrentMeta();
        showEditor();
        state.selected = { type: 'note', id: nid, dir };
        renderTree();
        if (domReady() && window.innerWidth <= 768) document.body.classList.remove('nav-open');
        setStatus('Opened “' + (n.t || 'Untitled') + '” — decrypted in your browser.', 'ok');
    } catch (e) {
        setStatus('Could not open note: ' + e.message, 'err');
    }
}

function newNote(dir) {
    if (state.dirty) saveNote(true);                    // values are captured synchronously inside saveNote
    const target = dir || (state.selected && state.selected.type === 'dir' ? state.selected.id : '');
    if (target) state.expanded.add(target);              // never hide the note we just created
    state.current = { nid: null, dir: target, created: new Date().toISOString() };
    $('title').value = '';
    $('content').value = '';
    state.dirty = false;
    updateSaveState();
    refreshCurrentMeta();
    showEditor();
    state.selected = null;
    renderTree();
    if (domReady() && window.innerWidth <= 768) document.body.classList.remove('nav-open');
    $('title').focus();
    setStatus('New note — saved automatically as you type (or Ctrl+S).', 'ok');
}

/* DOM-free core: encrypt + upload one note and refresh the cache entry.
 * Used by the UI and by the notebook-import tests. */
async function uploadNote(nid, dir, title, content, createdIso) {
    const now = new Date().toISOString();
    const blob = await encString(state.key, JSON.stringify({ t: title, c: content, cr: createdIso || now, up: now }));
    const j = await api('POST', { action: 'note', id: nid, dir: dir || '' }, { data: blob });
    state.index.notes[nid] = { t: title, up: now, d: dir || '' };
    if (j && typeof j.used === 'number') state.quota.used = j.used;
    return blob;
}

async function saveNote(silent = false) {
    if (!state.current) { if (!silent) setStatus('No note is open.', 'warn'); return; }
    if (!state.dirty) { if (!silent) setStatus('No pending changes — everything is already saved.', 'ok'); return; }
    const title = $('title').value.trim() || 'Untitled';
    const content = $('content').value;
    try {
        if (!state.current.nid) state.current.nid = randomHex(8);
        if (!silent) setStatus('Encrypting & uploading…');
        await uploadNote(state.current.nid, state.current.dir, title, content, state.current.created);
        await saveIndexCache();
        /* make sure the note exists in the in-memory tree model, so a brand-
           new note shows up in the file manager immediately */
        const sNid = state.current.nid, sDir = state.current.dir || '';
        if (sDir === '') {
            if (!state.tree.notes.includes(sNid)) state.tree.notes.push(sNid);
        } else {
            let d = state.tree.dirs.find(x => x.id === sDir);
            if (!d) { d = { id: sDir, notes: [] }; state.tree.dirs.push(d); }
            if (!d.notes.includes(sNid)) d.notes.push(sNid);
        }
        state.dirty = false;
        updateSaveState();
        refreshCurrentMeta();
        renderTree();
        if (!silent) setStatus('Saved — encrypted with AES-256-GCM before it left the browser.', 'ok');
    } catch (e) {
        setStatus('Save failed: ' + e.message, 'err');
    }
}

function markDirty() {
    if (!state.current) return;
    state.dirty = true;
    updateSaveState();
    clearTimeout(state.autosaveTimer);
    state.autosaveTimer = setTimeout(() => { saveNote(true); }, AUTOSAVE_MS);
}

function closeEditor() {
    state.current = null;
    state.dirty = false;
    clearTimeout(state.autosaveTimer);
    if (domReady()) showWelcome();
    updateToolbar();
}

async function deleteSelectedNote() {
    const target = noteTarget();
    if (!target) { setStatus('Select a note to delete first.', 'warn'); return; }
    const t = (state.current && state.current.nid === target.nid)
        ? $('title').value.trim() || 'Untitled'
        : indexNote(target.nid).t;
    const ok = await confirmDlg(
        'Delete “' + t + '” permanently?\nThe server copy is gone for good — there is no trash.',
        'Delete note', true);
    if (!ok) return;
    try {
        await api('DELETE', { action: 'note', id: target.nid, dir: target.dir });
        delete state.index.notes[target.nid];
        try { await saveIndexCache(); } catch { /* cache is expendable */ }
        state.tree.notes = state.tree.notes.filter(x => x !== target.nid);
        for (const d of state.tree.dirs) d.notes = d.notes.filter(x => x !== target.nid);
        if (state.current && state.current.nid === target.nid) closeEditor();
        if (state.selected && state.selected.type === 'note' && state.selected.id === target.nid) state.selected = null;
        state.plaintext.delete(target.nid);
        renderTree();
        setStatus('Note deleted.', 'ok');
    } catch (e) {
        setStatus('Delete failed: ' + e.message, 'err');
    }
}

/* ---------- folders ---------- */

async function newDir() {
    const raw = await promptDlg('Create a new folder. (Folders are one level deep for now.)', 'Folder name', '', 'New folder');
    const name = (raw || '').trim();
    if (!name) return;
    if (name.length > 60) { setStatus('Folder name too long (max 60 characters).', 'err'); return; }
    const did = randomHex(8);
    try {
        const meta = await encString(state.key, JSON.stringify({ n: name, cr: new Date().toISOString() }));
        await api('POST', { action: 'dir', id: did }, { data: meta });
        state.tree.dirs.push({ id: did, notes: [] });
        state.index.dirs[did] = { n: name };
        await saveIndexCache();
        state.expanded.add(did);
        state.selected = { type: 'dir', id: did };
        renderTree();
        refreshCurrentMeta();
        setStatus('Folder “' + name + '” created — new notes go inside it when it is selected.', 'ok');
    } catch (e) {
        setStatus('Could not create folder: ' + e.message, 'err');
    }
}

async function renameDir(did) {
    const cur = dirName(did);
    const raw = await promptDlg('Rename folder:', 'Folder name', cur, 'Rename folder');
    const name = (raw || '').trim();
    if (!name || name === cur) return;
    if (name.length > 60) { setStatus('Folder name too long (max 60 characters).', 'err'); return; }
    try {
        const meta = await encString(state.key, JSON.stringify({ n: name, cr: new Date().toISOString() }));
        await api('POST', { action: 'dir', id: did }, { data: meta });   // upsert
        state.index.dirs[did] = { n: name };
        await saveIndexCache();
        renderTree();
        refreshCurrentMeta();
        setStatus('Folder renamed to “' + name + '”.', 'ok');
    } catch (e) {
        setStatus('Rename failed: ' + e.message, 'err');
    }
}

async function deleteDir(did) {
    const d = state.tree.dirs.find(x => x.id === did);
    if (!d) return;
    const n = d.notes.length;
    const msg = n === 0
        ? 'Delete folder “' + dirName(did) + '”? (It is empty.)'
        : 'Delete folder “' + dirName(did) + '” and its ' + n + ' note(s)?\nEverything inside is permanently deleted — there is no trash.';
    const ok = await confirmDlg(msg, 'Delete folder', true);
    if (!ok) return;
    try {
        await api('DELETE', { action: 'dir', id: did });
        for (const nid of d.notes) {
            delete state.index.notes[nid];
            state.plaintext.delete(nid);
        }
        delete state.index.dirs[did];
        state.tree.dirs = state.tree.dirs.filter(x => x.id !== did);
        state.expanded.delete(did);
        if (state.selected && state.selected.type === 'dir' && state.selected.id === did) state.selected = null;
        if (state.current && state.current.dir === did) closeEditor();
        try { await saveIndexCache(); } catch { /* cache is expendable */ }
        renderTree();
        refreshCurrentMeta();
        setStatus('Folder deleted.', 'ok');
    } catch (e) {
        setStatus('Delete failed: ' + e.message, 'err');
    }
}

/* ---------- move ---------- */

async function moveCurrentNote(toDir) {
    if (!state.current || !state.current.nid) return;
    toDir = toDir || '';
    const from = state.current.dir || '';
    if (toDir === from) { populateMoveSelect(from); return; }
    const nid = state.current.nid;
    try {
        await api('POST', { action: 'move', id: nid, from, to: toDir });
        if (from === '') state.tree.notes = state.tree.notes.filter(x => x !== nid);
        else {
            const d = state.tree.dirs.find(x => x.id === from);
            if (d) d.notes = d.notes.filter(x => x !== nid);
        }
        if (toDir === '') state.tree.notes.push(nid);
        else {
            const d = state.tree.dirs.find(x => x.id === toDir);
            if (d) d.notes.push(nid);
        }
        if (state.index.notes[nid]) state.index.notes[nid].d = toDir;
        await saveIndexCache();
        state.current.dir = toDir;
        state.selected = { type: 'note', id: nid, dir: toDir };
        refreshCurrentMeta();
        renderTree();
        setStatus('Note moved to ' + (toDir ? 'folder “' + dirName(toDir) + '”' : 'the top level') + '.', 'ok');
    } catch (e) {
        setStatus('Move failed: ' + e.message, 'err');
        populateMoveSelect(state.current.dir);
    }
}

/* ---------- refresh / quota ---------- */

async function refreshTree() {
    const j = await api('GET', { action: 'tree' });
    state.tree = j.tree || { notes: [], dirs: [] };
    state.purgeEpoch = Number(j.purgeEpoch) || 0;
    if (typeof j.serverId === 'string' && j.serverId !== '') state.serverId = j.serverId;
    if (typeof j.used === 'number') state.quota.used = j.used;
    if (typeof j.quota === 'number') state.quota.limit = j.quota;
    updateQuota();
}

function updateQuota() {
    if (!domReady()) return;
    const pct = state.quota.limit ? Math.min(100, 100 * state.quota.used / state.quota.limit) : 0;
    $('quotafill').style.width = pct.toFixed(1) + '%';
    $('quotatext').textContent = fmtBytes(state.quota.used) + ' of ' + fmtBytes(state.quota.limit) + ' used'
        + (pct > 85 ? ' — nearly full' : '');
}

/* ---------- verify ---------- */

async function verifyCurrentNote() {
    if (!state.current || !state.current.nid) {
        setStatus('Open a note first — Verify then shows what the server actually stores.', 'warn');
        return;
    }
    try {
        setStatus('Fetching the raw ciphertext…');
        const j = await api('GET', { action: 'note', id: state.current.nid, dir: state.current.dir || '' });
        const raw = j.data;
        const rawBytes = b64ToBytes(raw);
        const hash = await sha256Hex(rawBytes);
        const plainRaw = await decString(state.key, raw);
        let plain = plainRaw;
        try {
            const n = parseNote(JSON.parse(plainRaw));
            if (n) plain = 'title: ' + (n.t || 'Untitled') + '\n\n' + n.c;   // human-readable, not the JSON envelope
        } catch { /* keep the raw decrypted string */ }
        $('verifyMeta').textContent = fmtBytes(rawBytes.length) + ' of ciphertext on the server · SHA-256 ' + hash;
        $('verifyRaw').textContent = raw.length > 400 ? raw.slice(0, 400) + ' … (' + raw.length + ' chars total)' : raw;
        $('verifyPlain').textContent = plain;
        $('dlgVerify').showModal();
        setStatus('Verification: what the server stores decrypts, in your browser, to exactly this text.', 'ok');
    } catch (e) {
        setStatus('Verify failed: ' + e.message, 'err');
    }
}

/* ---------- search ---------- */

function onSearchInput() {
    state.searchQuery = $('search').value.trim().toLowerCase();
    renderTree();
    if (state.searchQuery && state.searchContent && !state.plaintextReady) {
        ensurePlaintextCache().then(renderTree);
    }
}

async function ensurePlaintextCache() {
    if (state.plaintextReady) return;
    const all = allNoteIds();
    let n = 0;
    for (const { nid, dir } of all) {
        if (state.plaintext.has(nid)) continue;
        try {
            const j = await api('GET', { action: 'note', id: nid, dir: dir || '' });
            const note = parseNote(JSON.parse(await decString(state.key, j.data)));
            if (note) { state.plaintext.set(nid, note.c); n++; }
        } catch { /* unreadable — skip */ }
    }
    state.plaintextReady = true;
    if (n) setStatus('Decrypted ' + n + ' note(s) locally for content search.', 'ok');
}

function renderSearchResults(box) {
    const q = state.searchQuery;
    const useContent = state.searchContent && state.plaintextReady;
    let hits = 0;
    for (const { nid, dir } of allNoteIds()) {
        let match = (indexNote(nid).t || '').toLowerCase().includes(q);
        if (!match && useContent) {
            const c = state.plaintext.get(nid);
            if (c && c.toLowerCase().includes(q)) match = true;
        }
        if (match) {
            box.appendChild(noteRow(nid, dir, dir ? dirName(dir) : ''));
            hits++;
        }
    }
    if (!hits) {
        const p = document.createElement('div');
        p.className = 'tremsg';
        p.textContent = 'No matches' + (useContent ? '' : ' (tick “contents” to search inside notes)') + '.';
        box.appendChild(p);
    }
}

/* ---------- administrator ---------- */

async function checkAdmin() {
    try {
        const j = await api('GET', { action: 'admin' });
        state.admin.registered = !!j.adminRegistered;
        state.admin.isMine = !!j.isAdmin;
    } catch {
        state.admin.registered = false;
        state.admin.isMine = false;
    }
}

function updateAdminUI() {
    $('btnPurgeEd').hidden = !state.admin.isMine;   // the purge button lives in the editor row now
    $('adminoffer').hidden = state.admin.registered;
    updateDeleteIdentityButtons();
    renderAdminAck();
}

async function registerAdmin() {
    const ok = await confirmDlg(
        'Register this identity as administrator?\n\n' +
        'The admin slot is claimed once, while it is free — nobody inherits it by accident.\n' +
        'An administrator can PURGE other users’ stored ciphertext, but can never read it\n' +
        '(zero-knowledge). Every purge is written to a server-side audit log.',
        'Register as administrator', false);
    if (!ok) return;
    try {
        await api('POST', { action: 'admin', register: '1' });
        await checkAdmin();
        updateAdminUI();
        setStatus('You are now the administrator — the [Purge All] button is in the row below your notes.', 'ok');
    } catch (e) {
        setStatus('Registration failed: ' + e.message, 'err');
    }
}

async function openPurgeDlg() {
    $('purgeConfirm').value = '';
    $('purgeGo').disabled = true;
    $('purgeState').textContent = '';
    $('purgeState').className = 'dlgstate';
    $('purgeStats').textContent = 'Counting what would be deleted…';
    $('dlgPurge').showModal();
    try {
        const j = await api('POST', { action: 'admin', purge: 'preview' });
        $('purgeStats').textContent = j.users === 0
            ? 'No other users have data on this server right now.'
            : 'This will permanently delete the stored data of ' + j.users + ' other user(s) — '
              + j.files + ' encrypted file(s). Your own notes are kept. This CANNOT be undone.';
    } catch (e) {
        $('purgeStats').textContent = 'Could not count: ' + e.message;
    }
}

async function doPurge() {
    if ($('purgeConfirm').value !== 'PURGE') return;
    $('purgeGo').disabled = true;
    $('purgeState').textContent = 'Purging…';
    try {
        const j = await api('POST', { action: 'admin', purge: '1' });
        $('purgeState').textContent = 'Done — deleted ' + j.users + ' user(s), ' + j.files
            + ' file(s). Written to the audit log.';
        $('purgeState').className = 'dlgstate ok';
        setStatus('Purge complete: ' + j.users + ' user(s), ' + j.files + ' file(s) deleted.', 'ok');
        await refreshTree();
        renderTree();
    } catch (e) {
        $('purgeState').textContent = 'Purge failed: ' + e.message;
        $('purgeState').className = 'dlgstate bad';
        $('purgeGo').disabled = false;
    }
}

/* ---------- identity state changes ---------- */

function resetViewState() {
    state.current = null;
    state.dirty = false;
    state.selected = null;
    state.expanded = new Set();
    state.plaintext = new Map();
    state.plaintextReady = false;
    state.searchQuery = '';
    state.index = { v: 3, notes: {}, dirs: {} };
    state.tree = { notes: [], dirs: [] };
    clearTimeout(state.autosaveTimer);
    if (domReady()) {
        $('search').value = '';
        $('searchContent').checked = false;
        $('title').value = '';
        $('content').value = '';
        showWelcome();
    }
}

async function bootAfterIdentityChange() {
    await refreshTree();
    await ensureIndex();
    await checkAdmin();
    if (domReady()) { updateAdminUI(); renderTree(); renderIdStatus(); }
    updateQuota();
}

/* ---------- identity export / import (.npid) ----------
 * The export file wraps {uid, key} in AES-256-GCM under a key derived from a
 * passphrase YOU choose (PBKDF2-SHA256). The server is not involved at all. */

async function exportIdentity(pass) {
    const file = await sealFile(ID_MAGIC, {
        uid: state.uid,
        key: bytesToB64(state.key),
        nick: state.nick || '',
        created: new Date().toISOString(),
    }, pass);
    downloadFile('privateNotepad-identity-' + state.uid + '.npid', JSON.stringify(file, null, 2));
}

async function readIdentityFile(fileObj, pass) {
    const payload = await openFile(fileObj, pass, ID_MAGIC);
    if (!ID_RE.test(payload.uid || '')) throw new Error('file contains no valid user id');
    let keyBytes;
    try { keyBytes = b64ToBytes(payload.key || ''); } catch { throw new Error('file contains no valid key'); }
    if (keyBytes.length !== 32) throw new Error('file contains no valid 256-bit key');
    /* Nickname is optional — older exports without it stay valid. */
    const nick = typeof payload.nick === 'string' ? payload.nick.slice(0, NICK_MAX) : '';
    return { uid: payload.uid, keyB64: payload.key, keyBytes, nick };
}

async function applyImportedIdentity(id) {
    localStorage.setItem(LS_UID, id.uid);
    localStorage.setItem(LS_KEY, id.keyB64);
    state.uid = id.uid;
    state.key = id.keyBytes;
    state.isNew = false;
    state.sessionOnly = false;        // a permanent import ends any session identity
    setNickname(id.nick || '');      // the exported file is the source of truth
    if (id.nick) { markNickAsked(); }
    else { try { localStorage.removeItem(LS_NICK_ASKED); } catch { /* ignore */ } }
    resetViewState();
    await bootAfterIdentityChange();
    const count = Object.keys(state.index.notes).length;
    setStatus('Identity imported — ' + count + ' note(s) loaded.', 'ok');
    /* An identity from an older export carries no nickname — ask once. */
    if (domReady()) await maybeAskNickname();
}

/* The import dialog is promise-driven so BOTH the buttons and the new-user
 * gate can await its outcome: 'permanent', 'session' or null (cancelled).
 * Only one import dialog can be open at a time. */
let importDialogResolve = null;

function openImportDialog() {
    const dlg = $('dlgImport');
    $('impFile').value = '';
    $('impPass').value = '';
    $('impGo').disabled = true;
    $('impSession').disabled = true;
    $('impState').textContent = '';
    $('impState').className = 'dlgstate';
    dlg.showModal();
    return new Promise(resolve => { importDialogResolve = resolve; });
}

function settleImportDialog(result) {
    const r = importDialogResolve;
    importDialogResolve = null;
    const dlg = $('dlgImport');
    if (dlg.open) dlg.close();
    if (r) r(result);
}

/* ---------- session-only identity import ----------
 * The identity (id + master key + nickname) lives in MEMORY only: nothing
 * is written to localStorage, and the provisional identity a fresh visit
 * generated is dropped, so the browser is left exactly as identity-less as
 * it was before. Closing or reloading the tab ends access — re-import, or
 * export first (the Export identity buttons work with session keys too). */
async function applySessionIdentity(id) {
    forgetStoredIdentity();
    state.uid = id.uid;
    state.key = id.keyBytes;
    state.isNew = false;
    state.sessionOnly = true;
    state.nick = (id.nick || '').trim().slice(0, NICK_MAX);   // memory only, never persisted
    if (domReady()) renderGreeting();
    resetViewState();
    await bootAfterIdentityChange();
    const count = Object.keys(state.index.notes).length;
    setStatus('Session identity ' + id.uid + ' active — ' + count + ' note(s) loaded. '
        + 'Nothing was saved in this browser: reload or close the tab and it is gone. '
        + 'Export the identity (or a notebook backup) before you leave if you want to keep them.', 'warn');
}

/* ---------- new-user gate: create vs import ----------
 * A browser with no saved identity — first visit, wiped by an admin purge or
 * a server re-init (detectPurgeReset), or after Delete Identity — is asked
 * what to do before anything is seeded. The provisional identity
 * loadIdentity() generated stays in localStorage until the gate resolves;
 * every branch keeps, replaces or drops it, so the browser never ends up
 * half-identified. Cancelling the choice is not offered: the dialog cannot
 * be dismissed without deciding (Esc is blocked). */

function forgetStoredIdentity() {
    for (const k of [LS_UID, LS_KEY, LS_NICK, LS_NICK_ASKED]) {
        try { localStorage.removeItem(k); } catch { /* ignore */ }
    }
}

function askNewUserChoice(msg) {
    return new Promise(resolve => {
        const dlg = $('dlgNewUser');
        $('newUserMsg').textContent = msg;
        dlg.oncancel = e => e.preventDefault();     // a decision is required — Esc must not skip it
        $('nuCreate').onclick = () => { dlg.close(); resolve('create'); };
        $('nuImport').onclick = () => { dlg.close(); resolve('import'); };
        dlg.showModal();
    });
}

async function gateNewIdentity(resetReason) {
    const msg = (resetReason === 'purge' || resetReason === 'reinit')
        ? (resetReason === 'purge'
            ? 'The administrator purged this server, so the identity stored in this browser was wiped — it can no longer open anything.'
            : 'The server’s note storage was wiped or reinitialised, so the identity stored in this browser was wiped — it can no longer open anything.')
          + '\n\nCreate a new identity, or import the one you exported earlier (.npid file + passphrase). '
          + 'Holding a full .npnb notebook backup? You can create an identity first and then use “Import Notebook” — '
          + 'it replaces this browser’s identity with the one inside the backup and restores every note.'
        : 'This browser has no saved identity yet.\n\n'
          + '[Create a new identity] generates a random id and a random 256-bit master key right here, in this browser, '
          + 'and stores them in this browser (localStorage).\n\n'
          + '[Import an identity] loads one exported from another browser (.npid file + its passphrase) — for a new '
          + 'computer, or to restore a notebook whose browser data was lost. A full .npnb backup can be imported '
          + 'afterwards with “Import Notebook”.';
    for (;;) {
        const choice = await askNewUserChoice(msg);
        if (choice === 'create') return 'create';
        const result = await openImportDialog();       // 'permanent' | 'session' | null
        if (result) return result;
    }
}

/* ---------- delete identity (this browser only) ----------
 * Removes id + key + nickname from localStorage (a session identity was
 * never there), then runs the new-user gate again. The zero-knowledge server
 * cannot be told to “forget” a user — the ciphertext stays on the server,
 * unreachable without the key — so without an export those notes are lost
 * for good.
 * The administrator is exempt: the UI refuses to delete the admin identity
 * (claim-once slot; the purge tool exists to protect this server). Like
 * everything honour-system in this app, clearing site data by hand still
 * works — no browser-local check can prevent that. */

function updateDeleteIdentityButtons() {
    for (const bid of ['btnDelIdentityEd']) {
        const b = $(bid);
        if (!b) continue;
        b.disabled = state.admin.isMine;
        b.title = state.admin.isMine
            ? 'The administrator identity cannot be deleted from this app.'
            : 'Delete this identity from this browser — the server keeps the ciphertext, unreachable without the key.';
    }
}

async function deleteIdentity() {
    if (state.admin.isMine) {
        setStatus('The administrator identity cannot be deleted from this app — the admin slot is claim-once, and the purge tool exists to protect this server.', 'err');
        return;
    }
    const ok = await confirmDlg(
        'Delete the identity for this browser?\n\n'
        + (state.sessionOnly
            ? 'This is a session-only identity — nothing was ever written to this browser.\n\n'
            : 'If you have not exported this identity (or a full notebook backup), every note you own becomes '
              + 'ciphertext forever: the key that decrypts them is about to be destroyed, and the server cannot help you.\n\n')
        + 'The encrypted notes stay on the server, unreachable. Afterwards you will be asked to create a new identity or import one.',
        'Delete identity', true);
    if (!ok) return;
    clearTimeout(state.autosaveTimer);
    forgetStoredIdentity();
    state.sessionOnly = false;
    state.nick = '';
    const fresh = loadIdentity();          // provisional id+key; the gate decides its fate
    state.uid = fresh.uid;
    state.key = fresh.key;
    state.isNew = true;
    resetViewState();
    await bootAfterIdentityChange();
    await gateNewIdentity('');
    await bootAfterIdentityChange();
    updateAdminUI();
    if (state.isNew && !state.sessionOnly) {
        const st = await seedNewIdentity('');
        await maybeAskNickname();
        if (st) setStatus(st, 'warn');
    }
}

/* Brand-new identity (chosen at the gate, or after a purge/re-init wipe):
 * seed the welcome note and return the status line explaining the situation.
 * Returns '' for anything that is not a fresh-and-empty identity (e.g. an
 * imported notebook was loaded instead). */
async function seedNewIdentity(resetReason) {
    if (!(state.isNew && !state.sessionOnly
          && state.tree.notes.length === 0 && state.tree.dirs.length === 0)) return '';
    const nid = await createWelcomeNote();
    if (nid) {
        await refreshTree();
        renderTree();
        await openNote(nid, '');
    }
    return resetReason === 'purge'
        ? 'The administrator purged the server — your old notes are gone for good. This browser was reset and a brand-new identity created; export it (Export identity, below your notes) to keep your notebook safe.'
        : resetReason === 'reinit'
            ? 'The server’s note storage was wiped or reinitialised — your old notes are gone for good. This browser was reset and a brand-new identity created; export it (Export identity, below your notes) to keep your notebook safe.'
            : 'New identity created in this browser — export it (Export identity, below your notes) to move your notebook elsewhere.';
}

/* ---------- notebook export / import (.npnb) ----------
 * Full backup: the identity PLUS every note blob and folder-metadata blob,
 * all sealed under a passphrase you choose. Importing on another browser
 * adopts that identity and re-uploads everything — the whole notebook moves. */

async function collectNotebookPayload() {
    const dirs = [];
    for (const d of state.tree.dirs) {
        try {
            const j = await api('GET', { action: 'dir', id: d.id });
            dirs.push({ id: d.id, meta: j.data, name: dirName(d.id) });
        } catch { /* skip unreadable folder */ }
    }
    const all = allNoteIds();
    const notes = [];
    for (let i = 0; i < all.length; i++) {
        const { nid, dir } = all[i];
        setStatus('Collecting note ' + (i + 1) + ' of ' + all.length + '…');
        try {
            const j = await api('GET', { action: 'note', id: nid, dir: dir || '' });
            notes.push({ id: nid, dir: dir || '', data: j.data });
        } catch { /* skip unreadable note */ }
    }
    return {
        uid: state.uid,
        key: bytesToB64(state.key),
        nick: state.nick || '',
        exported: new Date().toISOString(),
        dirs, notes,
    };
}

async function exportNotebook(pass) {
    const plain = await collectNotebookPayload();
    const file = await sealFile(NB_MAGIC, plain, pass);
    downloadFile('privateNotepad-' + state.uid + '.npnb', JSON.stringify(file, null, 2));
    return plain;
}

/* DOM-free core: adopt the payload identity and re-upload every blob. */
async function restoreNotebookPayload(payload) {
    localStorage.setItem(LS_UID, payload.uid);
    localStorage.setItem(LS_KEY, payload.key);
    state.uid = payload.uid;
    state.key = b64ToBytes(payload.key);
    state.isNew = false;
    setNickname(typeof payload.nick === 'string' ? payload.nick : '');
    if (payload.nick) { markNickAsked(); }
    else { try { localStorage.removeItem(LS_NICK_ASKED); } catch { /* ignore */ } }
    resetViewState();

    let dirCount = 0, noteCount = 0, errors = 0;
    state.index = { v: 3, notes: {}, dirs: {} };
    for (const d of payload.dirs) {
        if (!ID_RE.test(d.id || '') || typeof d.meta !== 'string') { errors++; continue; }
        try {
            await api('POST', { action: 'dir', id: d.id }, { data: d.meta });
            dirCount++;
            try {
                const meta = JSON.parse(await decString(state.key, d.meta));
                state.index.dirs[d.id] = { n: (typeof meta.n === 'string' && meta.n) || '(unnamed folder)' };
            } catch { state.index.dirs[d.id] = { n: '(unreadable)' }; }
        } catch { errors++; }
    }
    for (const n of payload.notes) {
        if (!ID_RE.test(n.id || '') || typeof n.data !== 'string') { errors++; continue; }
        const dir = ID_RE.test(n.dir || '') ? n.dir : '';
        try {
            await api('POST', { action: 'note', id: n.id, dir }, { data: n.data });
            noteCount++;
            try {
                const note = parseNote(JSON.parse(await decString(state.key, n.data)));
                state.index.notes[n.id] = note
                    ? { t: note.t, up: note.up, d: dir }
                    : { t: '(unreadable)', up: '', d: dir };
            } catch { state.index.notes[n.id] = { t: '(unreadable)', up: '', d: dir }; }
        } catch { errors++; }
    }
    try { await saveIndexCache(); } catch { /* rebuild will fix it later */ }
    await refreshTree();
    await checkAdmin();
    if (domReady()) { updateAdminUI(); renderTree(); renderIdStatus(); }
    updateQuota();
    return { dirCount, noteCount, errors };
}

async function importNotebook(fileObj, pass) {
    const payload = await openFile(fileObj, pass, NB_MAGIC);
    if (!ID_RE.test(payload.uid || '')) throw new Error('file contains no valid user id');
    let keyBytes;
    try { keyBytes = b64ToBytes(payload.key || ''); } catch { throw new Error('file contains no valid key'); }
    if (keyBytes.length !== 32) throw new Error('file contains no valid 256-bit key');
    if (!Array.isArray(payload.notes) || !Array.isArray(payload.dirs)) {
        throw new Error('malformed notebook payload');
    }
    const ok = await confirmDlg(
        'Restore this notebook backup?\n\n' +
        'It contains the identity ' + payload.uid + ' with ' + payload.notes.length + ' note(s) in '
        + payload.dirs.length + ' folder(s), exported ' + (payload.exported || '?') + '.\n\n' +
        'The identity stored in THIS browser will be replaced by it. Notes already on the server\n' +
        'under the current identity stay there but become invisible. Items with the same id are overwritten.',
        'Replace identity & restore', true);
    if (!ok) return null;
    const res = await restoreNotebookPayload(payload);
    setStatus('Notebook restored: ' + res.noteCount + ' note(s), ' + res.dirCount + ' folder(s)'
        + (res.errors ? ', ' + res.errors + ' item(s) skipped' : '') + '.', res.errors ? 'warn' : 'ok');
    if (domReady()) await maybeAskNickname();
    return res;
}

/* ---------- theme ---------- */

function applyTheme(t) {
    if (!domReady()) return;
    document.documentElement.setAttribute('data-theme', t);
    try { localStorage.setItem(LS_THEME, t); } catch { /* ignore */ }
    const btn = $('themeToggle');
    btn.innerHTML = t === 'dark' ? SUN_SVG : MOON_SVG;   // icon shows the theme you'd switch TO
    btn.title = t === 'dark' ? 'Switch to light theme' : 'Switch to dark theme';
}

function initTheme() {
    let t = null;
    try { t = localStorage.getItem(LS_THEME); } catch { /* ignore */ }
    if (t !== 'dark' && t !== 'light') {
        t = (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) ? 'light' : 'dark';
    }
    applyTheme(t);
}

function toggleTheme() {
    const cur = document.documentElement.getAttribute('data-theme') || 'dark';
    applyTheme(cur === 'dark' ? 'light' : 'dark');
}

/* ---------- generic dialogs ---------- */

function confirmDlg(msg, okLabel, danger) {
    return new Promise(resolve => {
        const dlg = $('dlgConfirm');
        let settled = false;
        const finish = v => { if (!settled) { settled = true; resolve(v); } };
        $('confirmMsg').textContent = msg;
        const ok = $('confirmOk'), cancel = $('confirmCancel');
        ok.textContent = okLabel || 'OK';
        ok.className = danger ? 'btn danger' : 'btn';
        ok.onclick = () => { finish(true); dlg.close(); };
        cancel.onclick = () => { finish(false); dlg.close(); };
        dlg.onclose = () => finish(false);                // Esc / backdrop close
        dlg.showModal();
    });
}

function promptDlg(msg, label, value, title) {
    return new Promise(resolve => {
        const dlg = $('dlgPrompt');
        let settled = false;
        const finish = v => { if (!settled) { settled = true; resolve(v); } };
        $('promptTitle').textContent = title || 'Enter a value';
        $('promptMsg').textContent = msg;
        $('promptLabel').textContent = label || 'Value';
        const input = $('promptInput');
        input.value = value || '';
        $('promptOk').onclick = () => { finish(input.value); dlg.close(); };
        $('promptCancel').onclick = () => { finish(null); dlg.close(); };
        dlg.onclose = () => finish(null);
        input.onkeydown = e => {
            if (e.key === 'Enter') { e.preventDefault(); finish(input.value); dlg.close(); }
        };
        dlg.showModal();
        input.focus();
        input.select();
    });
}

/* ---------- nickname (local only; travels inside encrypted exports) ---------- */

const NICK_MAX = 40;

function setNickname(v) {
    state.nick = (v || '').trim().slice(0, NICK_MAX);
    try { localStorage.setItem(LS_NICK, state.nick); } catch { /* private mode */ }
    if (domReady()) renderGreeting();
}

async function editNickname() {
    const raw = await promptDlg(
        'Stored only in this browser and inside your encrypted exports\n' +
        '(.npid / .npnb) — the server never sees it. Used to greet you on the\n' +
        'welcome screen. Empty + OK clears it.',
        'Nickname', state.nick || '', 'Your nickname');
    if (raw === null) return;                       // cancelled
    setNickname(raw);
    setStatus(state.nick
        ? 'Nickname saved — it travels with your identity exports.'
        : 'Nickname cleared.', 'ok');
}

function nickAsked() {
    try { return localStorage.getItem(LS_NICK_ASKED) === '1'; } catch { return false; }
}
function markNickAsked() {
    try { localStorage.setItem(LS_NICK_ASKED, '1'); } catch { /* ignore */ }
}

/* Ask for a nickname ONCE for any identity that does not have one yet —
   freshly created, already present from before the feature, or imported
   from an older export. Users who skip are never nagged again; the ✎
   chip on the welcome screen always allows setting one later. */
async function maybeAskNickname() {
    if (state.nick || nickAsked()) return;
    const raw = await promptDlg(
        'Welcome! Pick a nickname so this notepad can greet you.\n' +
        'It stays in this browser and inside your encrypted exports —\n' +
        'the server never sees it. Skip for now; add one later with ✎.',
        'Nickname', '', 'Please pick a nickname');
    markNickAsked();
    if (raw && raw.trim()) {
        setNickname(raw);
        if (domReady()) setStatus('Nickname saved — it travels with your identity exports.', 'ok');
    }
    if (domReady()) renderIdStatus();
}

/* ---------- first-visit instructions ---------- */

const WELCOME_NOTE_TITLE = 'Read me first';
/* The welcome-note text lives in readmefirst.txt next to index.html so it can
   be edited without touching app.js. It is fetched when a brand-new identity
   is created; WELCOME_NOTE_FALLBACK is only used if the fetch fails. */
const WELCOME_NOTE_FALLBACK =
    'Welcome to PrivateNotepad v3 — a zero-knowledge notepad.\n\n'
    + '(The full "Read me first" text could not be loaded from readmefirst.txt.)';

async function welcomeNoteBody() {
    try {
        const res = await fetch('readmefirst.txt', { cache: 'no-store' });
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const text = (await res.text()).replace(/\r\n/g, '\n').trim();
        return text || WELCOME_NOTE_FALLBACK;
    } catch (e) {
        console.warn('readmefirst.txt unavailable, using fallback:', e.message);
        return WELCOME_NOTE_FALLBACK;
    }
}

async function createWelcomeNote() {
    const nid = randomHex(8);
    try {
        await uploadNote(nid, '', WELCOME_NOTE_TITLE, await welcomeNoteBody(), new Date().toISOString());
        await saveIndexCache();
        return nid;
    } catch (e) {
        setStatus('Could not create the welcome note: ' + e.message, 'err');
        return null;
    }
}

function renderGreeting() {
    const el = $('welcomeGreet');
    if (!el) return;
    el.textContent = state.nick
        ? (state.isNew ? 'Welcome, ' + state.nick : 'Welcome back, ' + state.nick)
        : 'Your zero-knowledge notepad';
}

function renderAdminAck() {
    const el = $('adminack');
    if (!el) return;
    el.hidden = !state.admin.isMine;
    el.textContent = '';
    if (state.admin.isMine) {
        const strong = document.createElement('strong');
        strong.textContent = '👑 You are the administrator of this server.';
        el.appendChild(strong);
        el.appendChild(document.createTextNode(
            ' The [Purge All] button is in the row below your notes; every purge is audit-logged.'));
    }
}

function renderIdStatus() {
    renderGreeting();
    const el = $('idstatus');
    if (!el) return;
    el.textContent = '';
    const strong = document.createElement('strong');
    strong.textContent = state.sessionOnly
        ? 'Session identity — NOT saved in this browser:'
        : state.isNew
            ? 'A new identity was created in this browser just now.'
            : 'Your identity for this browser:';
    el.appendChild(strong);
    if (!state.isNew || state.sessionOnly) {
        el.appendChild(document.createTextNode(' '));
        const code = document.createElement('code');
        code.textContent = state.uid;
        el.appendChild(code);
        el.appendChild(document.createTextNode(state.sessionOnly
            ? ' — in memory only, until this tab is closed or reloaded.'
            : ' — the master key lives only here.'));
    }
}

/* ---------- dialog wiring ---------- */

function wirePassPair(pass1Id, pass2Id, stateId, goId, readyMsg) {
    const p1 = $(pass1Id), p2 = $(pass2Id), btn = $(goId), st = $(stateId);
    const refresh = () => {
        let ok = false, msg = '', cls = '';
        if (!p1.value && !p2.value) {
            msg = 'Choose a passphrase (min. ' + MIN_PASS_LEN + ' characters), typed twice.';
        } else if (p1.value.length < MIN_PASS_LEN || p2.value.length < MIN_PASS_LEN) {
            msg = 'Too short — at least ' + MIN_PASS_LEN + ' characters in each field.';
            cls = 'bad';
        } else if (p1.value !== p2.value) {
            msg = 'The two passphrases do not match yet.';
            cls = 'bad';
        } else {
            ok = true; cls = 'ok'; msg = readyMsg;
        }
        btn.disabled = !ok;
        btn.classList.toggle('ready', ok);
        st.textContent = msg;
        st.className = 'dlgstate ' + cls;
    };
    p1.addEventListener('input', refresh);
    p2.addEventListener('input', refresh);
    refresh();
    return refresh;
}

function wireFileDlg(fileId, passId, goIds, readyMsg, emptyMsg) {
    const f = $(fileId), p = $(passId);
    const btns = (Array.isArray(goIds) ? goIds : [goIds]).map(id => $(id)).filter(Boolean);
    const refresh = () => {
        const ok = f.files.length > 0 && p.value.length > 0;
        for (const b of btns) {
            b.disabled = !ok;
            b.classList.toggle('ready', ok);
        }
    };
    f.addEventListener('change', refresh);
    p.addEventListener('input', refresh);
    refresh();
}

function wireDialogs() {
    /* identity export (.npid) — the button row below the note */
    const dlgExport = $('dlgExport');
    const refreshExp = wirePassPair('expPass', 'expPass2', 'expState', 'expGo',
        'Ready — your identity will be encrypted and downloaded as a .npid file.');
    const openExportId = () => {
        $('expPass').value = ''; $('expPass2').value = ''; refreshExp();
        dlgExport.showModal();
    };
    $('btnExportIdEd').addEventListener('click', openExportId);
    $('expCancel').addEventListener('click', () => dlgExport.close());
    $('expGo').addEventListener('click', async () => {
        try {
            setStatus('Deriving wrapping key (PBKDF2, 250k iterations)…');
            await exportIdentity($('expPass').value);
            dlgExport.close();
            setStatus('Identity exported to a .npid file. Lose that passphrase and the file is useless forever.', 'warn');
        } catch (e) { setStatus('Export failed: ' + e.message, 'err'); }
    });

    /* identity import (.npid) — permanent OR session-only; promise-driven so
       the new-user gate can await the outcome (openImportDialog/settle) */
    wireFileDlg('impFile', 'impPass', ['impGo', 'impSession'], '', '');
    const openImport = () => { openImportDialog(); };
    $('btnImportIdEd').addEventListener('click', openImport);
    $('impCancel').addEventListener('click', () => settleImportDialog(null));
    $('dlgImport').addEventListener('close', () => {
        /* Esc (or any close that was not a settled import) resolves null */
        if (importDialogResolve) settleImportDialog(null);
    });
    const doImport = async mode => {
        const f = $('impFile').files[0];
        const p = $('impPass').value;
        if (!f || !p) return;
        try {
            setStatus('Decrypting identity file…');
            const id = await readIdentityFile(f, p);
            if (mode === 'permanent') {
                const ok = await confirmDlg(
                    'Import this identity PERMANENTLY?\n\n' +
                    'The id, master key and nickname are saved in this browser (localStorage) — they survive reloads and restarts.\n' +
                    'The identity stored here now is replaced: its notes stay on the server, but are no longer visible.',
                    'Import permanently', true);
                if (!ok) return;
                await applyImportedIdentity(id);
                settleImportDialog('permanent');
            } else {
                const ok = await confirmDlg(
                    'Import this identity for THIS SESSION ONLY?\n\n' +
                    'The id and master key live in memory only — nothing is written to this browser, and they are gone when you close or reload the tab.\n' +
                    'Good for a one-off look: export the identity (or a notebook backup) before you leave if you want to keep the notes.',
                    'Import for this session', true);
                if (!ok) return;
                await applySessionIdentity(id);
                settleImportDialog('session');
            }
        } catch (e) { setStatus('Import failed: ' + e.message, 'err'); }
    };
    $('impGo').addEventListener('click', () => doImport('permanent'));
    $('impSession').addEventListener('click', () => doImport('session'));

    /* notebook export (.npnb) — the button row below the note */
    const dlgExportNb = $('dlgExportNb');
    const refreshExpNb = wirePassPair('expNbPass', 'expNbPass2', 'expNbState', 'expNbGo',
        'Ready — the full notebook (identity + all notes) will be encrypted and downloaded.');
    const openExportNb = () => {
        $('expNbPass').value = ''; $('expNbPass2').value = ''; refreshExpNb();
        dlgExportNb.showModal();
    };
    $('btnExportNbEd').addEventListener('click', openExportNb);
    $('expNbCancel').addEventListener('click', () => dlgExportNb.close());
    $('expNbGo').addEventListener('click', async () => {
        try {
            setStatus('Deriving wrapping key (PBKDF2, 250k iterations)…');
            await exportNotebook($('expNbPass').value);
            dlgExportNb.close();
            setStatus('Notebook backed up to a .npnb file (identity + every note). Store it safely.', 'warn');
        } catch (e) { setStatus('Backup failed: ' + e.message, 'err'); }
    });

    /* notebook import (.npnb) — the button row below the note */
    const dlgImportNb = $('dlgImportNb');
    wireFileDlg('impNbFile', 'impNbPass', 'impNbGo', '', '');
    const openImportNb = () => {
        $('impNbFile').value = ''; $('impNbPass').value = '';
        dlgImportNb.showModal();
    };
    $('btnImportNbEd').addEventListener('click', openImportNb);
    $('impNbCancel').addEventListener('click', () => dlgImportNb.close());
    $('impNbGo').addEventListener('click', async () => {
        const f = $('impNbFile').files[0];
        const p = $('impNbPass').value;
        if (!f || !p) return;
        try {
            setStatus('Decrypting notebook backup…');
            await importNotebook(f, p);
            dlgImportNb.close();
        } catch (e) { setStatus('Restore failed: ' + e.message, 'err'); }
    });

    /* delete identity — button row below the note (disabled for the admin) */
    $('btnDelIdentityEd').addEventListener('click', deleteIdentity);

    /* verify + purge close buttons */
    $('verifyClose').addEventListener('click', () => $('dlgVerify').close());
    $('purgeCancel').addEventListener('click', () => $('dlgPurge').close());
    $('purgeX').addEventListener('click', () => $('dlgPurge').close());
}

/* ---------- events ---------- */

function wireEvents() {
    /* toolbar */
    $('btnNewNote').addEventListener('click', () => newNote(''));
    $('btnNewNoteBottom').addEventListener('click', () => newNote(''));
    $('btnNewDir').addEventListener('click', newDir);
    $('btnDelNote').addEventListener('click', deleteSelectedNote);
    $('btnDelDir').addEventListener('click', () => {
        if (state.selected && state.selected.type === 'dir') deleteDir(state.selected.id);
        else setStatus('Select a folder in the tree first.', 'warn');
    });
    $('btnVerify').addEventListener('click', verifyCurrentNote);
    $('btnRebuild').addEventListener('click', async () => {
        try {
            await refreshTree();
            const failed = await ensureIndex(true);
            renderTree();
            setStatus(failed
                ? 'View rebuilt — ' + failed + ' item(s) could not be decrypted with this key.'
                : 'View rebuilt from the server listing.', failed ? 'warn' : 'ok');
        } catch (e) { setStatus('Rebuild failed: ' + e.message, 'err'); }
    });

    /* search */
    $('search').addEventListener('input', onSearchInput);
    $('search').addEventListener('keydown', e => {
        if (e.key === 'Escape') { $('search').value = ''; state.searchQuery = ''; renderTree(); }
    });
    $('searchContent').addEventListener('change', async e => {
        state.searchContent = e.target.checked;
        if (state.searchContent && !state.plaintextReady) await ensurePlaintextCache();
        renderTree();
    });

    /* editor */
    $('btnFirstNote').addEventListener('click', () => newNote(''));
    /* editor Save/Delete buttons were removed (autosave + navigator delete
       icon cover both); Ctrl+S remains as a manual-save shortcut. */
    $('title').addEventListener('input', markDirty);
    $('content').addEventListener('input', markDirty);
    $('moveto').addEventListener('change', e => moveCurrentNote(e.target.value));

    /* admin */
    $('btnRegister').addEventListener('click', registerAdmin);
    $('btnPurgeEd').addEventListener('click', openPurgeDlg);
    $('purgeConfirm').addEventListener('input', () => {
        $('purgeGo').disabled = $('purgeConfirm').value !== 'PURGE';
    });
    $('purgeGo').addEventListener('click', doPurge);

    /* home (welcome screen — also the one place the admin offer lives) */
    $('homeLink').addEventListener('click', () => { showWelcome(); });
    $('btnNick').addEventListener('click', editNickname);

    /* theme + mobile nav */
    $('themeToggle').addEventListener('click', toggleTheme);
    $('navToggle').addEventListener('click', () => document.body.classList.toggle('nav-open'));
    $('navoverlay').addEventListener('click', () => document.body.classList.remove('nav-open'));

    /* keyboard shortcuts */
    document.addEventListener('keydown', e => {
        if ((e.ctrlKey || e.metaKey) && e.key === 's') { e.preventDefault(); saveNote(false); }
        /* Ctrl+N is deliberately NOT bound: every major browser claims it
           for its own new-window/new-tab action and will not let a page
           cancel it. New notes have real buttons instead — the toolbar
           icon and the [+ New note] button below the note. */
    });

    /* unsaved-changes guard (autosave should have fired, but belt and braces) */
    window.addEventListener('beforeunload', e => {
        if (state.dirty) { e.preventDefault(); e.returnValue = ''; }
    });

    wireDialogs();
}

/* ---------- init ---------- */

async function init() {
    if (!domReady()) return;
    if (!window.isSecureContext || !(window.crypto && crypto.subtle)) {
        setStatus('WebCrypto unavailable: open this page on localhost or over HTTPS.', 'err');
        return;
    }
    initTheme();
    const id = loadIdentity();
    state.uid = id.uid;
    state.key = id.key;
    state.isNew = id.isNew;
    state.nick = id.nick || '';
    wireEvents();

    let resetReason = '';
    try {
        await refreshTree();
        await checkAdmin();
        /* Admin purges wipe every non-admin user's server data, and a manual
           delete of ./data wipes everyone's. Either way the stored identity is
           now stale: detectPurgeReset() drops it, and everything below runs as
           a brand-new visitor. */
        resetReason = detectPurgeReset();
        /* A browser with no saved identity is asked: create a new one, or
           import an exported identity — permanently or for this session.
           The result keeps init from overwriting the import's own status
           line with the generic "Ready — …" one. */
        let gateResult = '';
        if (state.isNew) gateResult = await gateNewIdentity(resetReason);
        await ensureIndex();
        updateAdminUI();
        updateQuota();
        renderTree();
        renderIdStatus();

        /* Brand-new identity (and not a session import): seed the welcome
           note; its status line gets the last word below. */
        const newIdentityStatus = state.sessionOnly ? '' : await seedNewIdentity(resetReason);
        if (!newIdentityStatus && !state.sessionOnly && gateResult !== 'permanent') {
            const count = Object.keys(state.index.notes).length;
            setStatus(count
                ? 'Ready — ' + count + ' note(s) available.'
                : 'Ready — empty notebook. Create your first note.', 'ok');
        }
        /* Nickname: asked once for ANY persisted identity without one yet —
           created just now, already present from before the feature, or
           imported from an older export file. Session identities are never
           persisted, so they are never asked (a nickname cannot be stored). */
        if (!state.sessionOnly) await maybeAskNickname();
        /* keep the identity/reset explanation as the last word on a first visit */
        if (newIdentityStatus) setStatus(newIdentityStatus, resetReason ? 'err' : 'warn');
        else if (resetReason && !state.isNew && !state.sessionOnly) {
            /* an imported identity met a purged / reinitialised server */
            setStatus(resetReason === 'purge'
                ? 'Heads-up: the server was purged since this browser’s last visit — any notes stored under the imported identity were deleted. Restore a .npnb notebook backup if you have one.'
                : 'Heads-up: the server’s note storage was wiped or reinitialised since this browser’s last visit — any notes stored under the imported identity were deleted. Restore a .npnb notebook backup if you have one.', 'err');
        }
    } catch (e) {
        setStatus('Server error: ' + e.message, 'err');
    }
}

/* Only boot in a real browser; under Node the module is loaded by the
 * integration tests, which drive the DOM-free core directly. */
if (domReady()) {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
}
