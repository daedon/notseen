'use strict';
/* PrivateNotepad v3 — integration tests.
 * Drives the DOM-free core of app.js against live php -S test servers:
 *   :8087  exact copy of api.php (50 MB quota)
 *   :8088  copy with QUOTA_BYTES = 1 MB (quota enforcement test)
 * Run:  node /tmp/pn-test.js   (after resetting /tmp/pntest/data)
 */
const fs = require('fs');

const APP = '/var/www/html/PrivateNotepad/app.js';
const DATA = '/tmp/pntest/data';
const SRC = fs.readFileSync(APP, 'utf8');

/* ---- shims ---- */
const store = new Map();
globalThis.localStorage = {
    getItem: k => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => { store.set(k, String(v)); },
    removeItem: k => { store.delete(k); },
};

const EXPORTS = ['state', 'loadIdentity', 'setApiBase', 'api', 'encString', 'decString',
    'parseNote', 'sealFile', 'openFile', 'randomHex', 'bytesToB64', 'b64ToBytes',
    'uploadNote', 'saveIndexCache', 'fetchIndexBlob', 'indexMatchesTree', 'rebuildIndex',
    'ensureIndex', 'refreshTree', 'allNoteIds', 'collectNotebookPayload',
    'restoreNotebookPayload', 'detectPurgeReset'];
const app = new Function(SRC + '\n;return {' + EXPORTS.map(n => n + ':' + n).join(', ') + '};')();
const { state } = app;

let passed = 0, failed = 0;
function ok(cond, label) {
    if (cond) { passed++; console.log('  PASS  ' + label); }
    else { failed++; console.log('  FAIL  ' + label); }
}
function eq(a, b, label) {
    ok(a === b, label + (a === b ? '' : '   (got ' + JSON.stringify(a) + ', want ' + JSON.stringify(b) + ')'));
}
async function throws(fn, re, label) {
    try { await fn(); ok(false, label + '   (did not throw)'); }
    catch (e) { ok(re ? re.test(e.message) : true, label + '   [' + e.message + ']'); }
}

const B87 = 'http://127.0.0.1:8087/api.php';
const B88 = 'http://127.0.0.1:8088/api.php';

(async () => {
    console.log('== 1. crypto core ==');
    const key = crypto.getRandomValues(new Uint8Array(32));
    const ct = await app.encString(key, 'hello world');
    eq(await app.decString(key, ct), 'hello world', 'encString/decString roundtrip');
    const raw = app.b64ToBytes(ct); raw[raw.length - 1] ^= 0xff;      // tamper with the GCM tag
    await throws(() => app.decString(key, app.bytesToB64(raw)), null, 'tampered ciphertext rejected');

    const sealed = await app.sealFile('TestMagic', { a: 1, b: 'two' }, 'correct horse');
    const opened = await app.openFile(sealed, 'correct horse', 'TestMagic');
    eq(opened.a, 1, 'sealFile/openFile roundtrip (field a)');
    eq(opened.b, 'two', 'sealFile/openFile roundtrip (field b)');
    await throws(() => app.openFile(sealed, 'wrong pass', 'TestMagic'), /wrong passphrase/i, 'wrong passphrase detected (GCM tag)');
    await throws(() => app.openFile(sealed, 'correct horse', 'OtherMagic'), /unrecognised/i, 'wrong magic rejected');

    console.log('== 2. note format migration ==');
    const v3 = app.parseNote({ t: 'T', c: 'C', cr: '2026-01-01T00:00:00.000Z', up: '2026-01-02T00:00:00.000Z' });
    eq(v3.t, 'T', 'parseNote v3 title');
    eq(v3.c, 'C', 'parseNote v3 content');
    const v2 = app.parseNote({ title: 'Old', content: 'Body' });
    eq(v2.t, 'Old', 'parseNote migrates v2 title');
    eq(v2.c, 'Body', 'parseNote migrates v2 content');
    eq(app.parseNote({ garbage: 1 }), null, 'parseNote rejects junk');

    console.log('== 3. identity ==');
    app.setApiBase(B87);
    const id1 = app.loadIdentity();
    ok(/^[a-f0-9]{16}$/.test(id1.uid), 'new uid is 16 hex chars');
    eq(id1.key.length, 32, 'new key is 256-bit');
    eq(id1.isNew, true, 'first loadIdentity reports isNew');
    const id1b = app.loadIdentity();
    eq(id1b.uid, id1.uid, 'second loadIdentity reuses stored uid');
    eq(id1b.isNew, false, 'second loadIdentity reports not-new');
    state.uid = id1.uid; state.key = id1.key; state.isNew = id1.isNew;

    console.log('== 4. tree / notes / index cache ==');
    await app.refreshTree();
    eq(state.tree.notes.length, 0, 'fresh user: empty tree');
    eq(state.quota.used, 0, 'fresh user: zero bytes used');
    const nid1 = app.randomHex(8), nid2 = app.randomHex(8);
    await app.uploadNote(nid1, '', 'First note', 'body one', new Date().toISOString());
    await app.uploadNote(nid2, '', 'Second note', 'body two', new Date().toISOString());
    await app.refreshTree();
    ok(state.tree.notes.includes(nid1) && state.tree.notes.includes(nid2), 'tree lists both notes');
    ok(state.quota.used > 0, 'quota usage reported after uploads');
    await app.saveIndexCache();
    const idx = await app.fetchIndexBlob();
    ok(idx && idx.v === 3, 'index blob stores and decrypts as v3');
    eq(idx.notes[nid1].t, 'First note', 'index caches the title');
    ok(app.indexMatchesTree(idx), 'index matches tree');

    console.log('== 5. folders + move + rename ==');
    const did = app.randomHex(8);
    const meta = await app.encString(state.key, JSON.stringify({ n: 'Recipes', cr: new Date().toISOString() }));
    await app.api('POST', { action: 'dir', id: did }, { data: meta });
    state.index.dirs[did] = { n: 'Recipes' };            // mirror what the UI's newDir() caches
    await app.refreshTree();
    ok(state.tree.dirs.some(d => d.id === did), 'tree shows the new folder');
    await app.api('POST', { action: 'move', id: nid1, from: '', to: did });
    await app.refreshTree();
    ok(state.tree.dirs.find(d => d.id === did).notes.includes(nid1), 'note moved into folder (server truth)');
    ok(!state.tree.notes.includes(nid1), 'note gone from root (server truth)');
    state.tree.notes = state.tree.notes.filter(x => x !== nid1);          // mirror the UI model update
    state.tree.dirs.find(d => d.id === did).notes.push(nid1);
    state.index.notes[nid1].d = did;
    ok(app.indexMatchesTree(state.index), 'index still matches after model sync');
    const meta2 = await app.encString(state.key, JSON.stringify({ n: 'Recipes!', cr: new Date().toISOString() }));
    await app.api('POST', { action: 'dir', id: did }, { data: meta2 });   // upsert = rename
    const metaGet = await app.api('GET', { action: 'dir', id: did });
    eq(JSON.parse(await app.decString(state.key, metaGet.data)).n, 'Recipes!', 'folder renamed via metadata upsert');

    console.log('== 6. v2 blob compatibility + index rebuild ==');
    const nidV2 = app.randomHex(8);
    const v2Blob = await app.encString(state.key, JSON.stringify({ title: 'old v2 note', content: 'v2 body' }));
    fs.writeFileSync(DATA + '/' + state.uid.slice(0, 2) + '/' + state.uid + '/' + nidV2, v2Blob);
    await app.refreshTree();
    ok(state.tree.notes.includes(nidV2), 'server listing picks up an injected v2-style blob');
    const v2raw = await app.api('GET', { action: 'note', id: nidV2, dir: '' });
    eq(app.parseNote(JSON.parse(await app.decString(state.key, v2raw.data))).t, 'old v2 note', 'v2 blob decrypts and migrates');
    const failedCount = await app.ensureIndex();          // cache desynced -> automatic rebuild
    eq(failedCount, 0, 'rebuild decrypts everything without failures');
    eq(state.index.notes[nidV2].t, 'old v2 note', 'rebuild lifted the v2 title into the cache');
    eq(state.index.dirs[did].n, 'Recipes!', 'rebuild lifted the folder name into the cache');
    state.lastStatus = { msg: '', cls: '' };
    await app.ensureIndex();                              // cache now valid -> must NOT rebuild
    eq(state.lastStatus.msg, '', 'valid cache is used without rebuilding');

    console.log('== 7. admin registration + purge + audit ==');
    let adm = await app.api('GET', { action: 'admin' });
    eq(adm.adminRegistered, false, 'no admin registered yet');
    await app.api('POST', { action: 'admin', register: '1' });
    adm = await app.api('GET', { action: 'admin' });
    eq(adm.isAdmin, true, 'registering user is admin');
    await throws(() => app.api('POST', { action: 'admin', register: '1' }), /already/i, 'second registration rejected (409)');

    const uid2 = app.randomHex(8);                        // "victim" identity
    state.uid = uid2;
    state.key = crypto.getRandomValues(new Uint8Array(32));
    const nidU2 = app.randomHex(8);
    await app.uploadNote(nidU2, '', 'victim note', 'victim body');
    await throws(() => app.api('POST', { action: 'admin', purge: '1' }), /Not the registered/i, 'non-admin purge rejected (403)');
    state.uid = id1.uid; state.key = id1.key;

    const treePre = await app.api('GET', { action: 'tree' });
    const epochBefore = treePre.purgeEpoch;
    ok(Number.isInteger(epochBefore) && epochBefore >= 0, 'tree reports a purge epoch (' + epochBefore + ')');
    const prev = await app.api('POST', { action: 'admin', purge: 'preview' });
    eq(prev.users, 1, 'purge preview counts the other user');
    ok(prev.files >= 1, 'purge preview counts files');
    eq(prev.purgeEpoch, epochBefore, 'preview does NOT advance the epoch');
    const res = await app.api('POST', { action: 'admin', purge: '1' });
    eq(res.users, 1, 'purge deleted 1 user');
    eq(res.purgeEpoch, epochBefore + 1, 'purge response reports the advanced epoch');
    await throws(() => app.api('GET', { action: 'note', id: nidU2, dir: '' }), /not found/i, 'victim note is gone');
    ok(!!(await app.api('GET', { action: 'note', id: nid1, dir: did })).data, 'admin own note survived');
    const treePost = await app.api('GET', { action: 'tree' });
    eq(treePost.purgeEpoch, epochBefore + 1, 'tree reports the advanced epoch after purge');
    const audit = fs.readFileSync(DATA + '/audit.log', 'utf8');
    ok(audit.includes('PURGE admin=' + id1.uid), 'audit log recorded the purge');
    ok(audit.includes('epoch=' + (epochBefore + 1)), 'audit log recorded the epoch');
    ok(audit.includes('REGISTER ' + id1.uid), 'audit log recorded the registration');

    console.log('== 7b. purge -> returning user starts fresh ==');
    /* Simulate a browser that visited BEFORE the purge: old identity +
       nickname in localStorage, stale epoch recorded. */
    const prevUid = state.uid, prevKey = state.key, prevIsNew = state.isNew, prevIsMine = state.admin.isMine;
    const uidV = app.randomHex(8);
    const keyV = crypto.getRandomValues(new Uint8Array(32));
    localStorage.setItem('privateNotepad_uid', uidV);
    localStorage.setItem('privateNotepad_key', app.bytesToB64(keyV));
    localStorage.setItem('privateNotepad_nick', 'Victor');
    localStorage.setItem('privateNotepad_nickAsked', '1');
    localStorage.setItem('privateNotepad_purgeSeen', String(epochBefore));
    const idV = app.loadIdentity();
    eq(idV.uid, uidV, 'returning visitor loads their stored identity');
    eq(idV.isNew, false, 'stored identity is not flagged new');
    state.uid = idV.uid; state.key = idV.key; state.isNew = false;
    state.admin.isMine = false;
    await app.refreshTree();
    eq(state.tree.notes.length, 0, 'purged user sees an empty tree');
    eq(state.purgeEpoch, epochBefore + 1, 'client picked up the new epoch from the tree');
    eq(app.detectPurgeReset(), 'purge', 'stale epoch + empty tree + non-admin => flagged as purged');
    ok(state.uid !== uidV && /^[a-f0-9]{16}$/.test(state.uid), 'a brand-new uid replaced the purged one');
    ok(state.key && state.key.length === 32, 'a fresh 256-bit master key was generated');
    ok(state.isNew === true, 'reset identity is flagged new (welcome flow will run)');
    eq(localStorage.getItem('privateNotepad_nick'), null, 'nickname wiped from localStorage');
    eq(localStorage.getItem('privateNotepad_nickAsked'), null, 'nickname-asked flag wiped');
    eq(localStorage.getItem('privateNotepad_purgeSeen'), String(epochBefore + 1), 'current epoch recorded for next visit');
    eq(app.detectPurgeReset(), '', 'no repeat reset once the epoch is current');

    state.admin.isMine = true;
    localStorage.setItem('privateNotepad_purgeSeen', String(epochBefore));
    const uidAdmin = state.uid;
    eq(app.detectPurgeReset(), '', 'the administrator is never reset by a purge');
    eq(state.uid, uidAdmin, 'admin identity untouched');

    /* Safety guard: a stale epoch alone must never destroy a live key while
       notes still exist behind it (e.g. a second tab wrote after the purge). */
    state.admin.isMine = false;
    localStorage.setItem('privateNotepad_purgeSeen', String(epochBefore));
    state.tree = { notes: ['aaaaaaaaaaaaaaaa'], dirs: [] };
    const uidGuard = state.uid;
    eq(app.detectPurgeReset(), '', 'non-empty tree + stale epoch => no reset (guard)');
    eq(state.uid, uidGuard, 'identity untouched while the guard holds');

    /* First-ever visit AFTER a purge (no epoch recorded) is simply new — no
       reset machinery fires for visitors who never had data. */
    localStorage.removeItem('privateNotepad_purgeSeen');
    localStorage.removeItem('privateNotepad_uid');
    localStorage.removeItem('privateNotepad_key');
    state.tree = { notes: [], dirs: [] };
    const idFresh = app.loadIdentity();
    state.uid = idFresh.uid; state.key = idFresh.key;
    eq(app.detectPurgeReset(), '', 'first visit after a purge is treated as a new identity, not a reset');

    console.log('== 7c. manual ./data delete -> returning user starts fresh ==');
    /* A manual `rm -rf data/` takes purge.epoch with it, so the epoch alone
       cannot catch it. The server therefore ships a per-generation token
       (data/server.id): the recreated directory has a NEW one, and a browser
       remembering a different token knows the whole store vanished. */
    await app.refreshTree();
    const srvId = state.serverId;
    ok(/^[a-f0-9]{32}$/.test(srvId), 'tree reports a 32-hex data-dir token');
    eq(localStorage.getItem('privateNotepad_serverId'), srvId, 'token recorded for the next visit');

    /* Simulate the aftermath: epoch file gone (epoch back to 0), recreated
       dir ships a new token, tree empty, non-admin, browser remembers both
       the old token and an old epoch. */
    state.tree = { notes: [], dirs: [] };
    state.purgeEpoch = 0;
    state.serverId = app.randomHex(16);
    state.admin.isMine = false;
    const uidW = app.randomHex(8);
    localStorage.setItem('privateNotepad_uid', uidW);
    localStorage.setItem('privateNotepad_key', app.bytesToB64(crypto.getRandomValues(new Uint8Array(32))));
    localStorage.setItem('privateNotepad_nick', 'Wiped');
    localStorage.setItem('privateNotepad_nickAsked', '1');
    const idW = app.loadIdentity();
    eq(idW.uid, uidW, 'returning visitor loads their stored identity');
    state.uid = idW.uid; state.key = idW.key; state.isNew = false;
    eq(app.detectPurgeReset(), 'reinit', 'new generation token + empty tree + non-admin => flagged as reinitialised');
    ok(state.uid !== uidW && /^[a-f0-9]{16}$/.test(state.uid), 'a brand-new uid replaced the wiped one');
    ok(state.key && state.key.length === 32, 'a fresh 256-bit master key was generated');
    eq(localStorage.getItem('privateNotepad_nick'), null, 'nickname wiped from localStorage');
    eq(localStorage.getItem('privateNotepad_nickAsked'), null, 'nickname-asked flag wiped');
    eq(localStorage.getItem('privateNotepad_serverId'), state.serverId, 'new token recorded for next visit');
    eq(app.detectPurgeReset(), '', 'no repeat reset once the token is current');

    /* Guards: a token mismatch alone must never destroy a live key, and the
       administrator is never reset. */
    state.tree = { notes: ['aaaaaaaaaaaaaaaa'], dirs: [] };
    state.serverId = app.randomHex(16);
    const uidG2 = state.uid;
    eq(app.detectPurgeReset(), '', 'non-empty tree + token mismatch => no reset (guard)');
    eq(state.uid, uidG2, 'identity untouched while the guard holds');
    state.tree = { notes: [], dirs: [] };
    state.admin.isMine = true;
    state.serverId = app.randomHex(16);
    const uidA2 = state.uid;
    eq(app.detectPurgeReset(), '', 'the administrator is never reset by a token mismatch');
    eq(state.uid, uidA2, 'admin identity untouched');

    /* Upgrade path: a browser from the epoch-only build has no token recorded
       yet. A remembered epoch + empty tree is treated as a wipe (one harmless
       reshuffle), and the token baseline is recorded from then on. */
    state.admin.isMine = false;
    localStorage.removeItem('privateNotepad_serverId');
    localStorage.setItem('privateNotepad_purgeSeen', '0');
    const uidU2 = app.randomHex(8);
    localStorage.setItem('privateNotepad_uid', uidU2);
    localStorage.setItem('privateNotepad_key', app.bytesToB64(crypto.getRandomValues(new Uint8Array(32))));
    app.loadIdentity();
    state.uid = localStorage.getItem('privateNotepad_uid'); state.isNew = false;
    eq(app.detectPurgeReset(), 'reinit', 'epoch-only browser + empty tree => treated as reinitialised (upgrade path)');
    ok(state.uid !== uidU2, 'upgraded browser got a fresh identity');
    eq(localStorage.getItem('privateNotepad_serverId'), state.serverId, 'token baseline recorded after the upgrade');

    /* restore the admin context sections 8+ rely on */
    state.uid = prevUid; state.key = prevKey; state.isNew = prevIsNew; state.admin.isMine = prevIsMine;
    await app.refreshTree();
    localStorage.setItem('privateNotepad_serverId', state.serverId);

    await app.api('DELETE', { action: 'note', id: app.randomHex(8), dir: '' });
    ok(true, 'delete of a nonexistent note is idempotent');
    await throws(() => app.api('POST', { action: 'move', id: nid2, from: '', to: 'ffffffffffffffff' }), /target directory/i, 'move into a nonexistent folder rejected');

    console.log('== 8. notebook backup (.npnb) full cycle ==');
    const payload = await app.collectNotebookPayload();
    eq(payload.dirs.length, 1, 'payload collected 1 folder');
    eq(payload.notes.length, 3, 'payload collected 3 notes');
    const nbFile = await app.sealFile('PrivateNotepad-notebook', payload, 'backup-pass');
    const openedNb = await app.openFile(nbFile, 'backup-pass', 'PrivateNotepad-notebook');
    eq(openedNb.notes.length, 3, 'sealed backup reopens with 3 notes');

    const uid3 = app.randomHex(8);                        // "new machine" identity
    state.uid = uid3;
    state.key = crypto.getRandomValues(new Uint8Array(32));
    const r = await app.restoreNotebookPayload(openedNb);
    eq(r.dirCount, 1, 'restored 1 folder');
    eq(r.noteCount, 3, 'restored 3 notes');
    eq(r.errors, 0, 'restore had no errors');
    await app.refreshTree();
    eq(state.tree.notes.length, 2, 'restored identity sees 2 root notes');
    eq(state.tree.dirs.length, 1, 'restored identity sees 1 folder');
    ok(state.tree.dirs[0].notes.includes(nid1), 'the moved note came back into its folder');
    const check = await app.api('GET', { action: 'note', id: nidV2, dir: '' });
    eq(app.parseNote(JSON.parse(await app.decString(state.key, check.data))).t, 'old v2 note', 'restored v2 note decrypts under the new identity');
    const savedKey = state.key;
    state.key = crypto.getRandomValues(new Uint8Array(32));   // wrong key
    await throws(() => app.api('GET', { action: 'note', id: nidV2, dir: '' }).then(j => app.decString(state.key, j.data)), null, 'a different key cannot decrypt the restored note');
    state.key = savedKey;

    console.log('== 9. quota enforcement (:8088, 1 MB limit) ==');
    app.setApiBase(B88);
    state.uid = app.randomHex(8);
    state.key = crypto.getRandomValues(new Uint8Array(32));
    const big = 'x'.repeat(300 * 1024);
    await app.uploadNote(app.randomHex(8), '', 'big1', big);
    await app.uploadNote(app.randomHex(8), '', 'big2', big);
    ok(true, 'two ~400 KB blobs accepted under the 1 MB quota');
    await throws(() => app.uploadNote(app.randomHex(8), '', 'big3', big), /quota/i, 'third blob rejected by the quota');

    console.log('== 10. manual ./data delete => new generation token (server side) ==');
    app.setApiBase(B87);
    state.uid = app.randomHex(8);
    state.key = crypto.getRandomValues(new Uint8Array(32));
    const t1 = await app.api('GET', { action: 'tree' });
    ok(/^[a-f0-9]{32}$/.test(t1.serverId || ''), 'tree ships the data-dir token');
    fs.rmSync(DATA, { recursive: true, force: true });        // exactly what a manual test reset does
    const t2 = await app.api('GET', { action: 'tree' });
    ok(t2.ok === true, 'server survives the deleted data dir (recreates it)');
    ok(/^[a-f0-9]{32}$/.test(t2.serverId || ''), 'the recreated dir ships a token');
    ok(t2.serverId !== t1.serverId, 'the token changed — a returning browser can tell the store is new');
    eq(t2.purgeEpoch, 0, 'the deleted epoch file does not come back');
    eq(t2.tree.notes.length, 0, 'the recreated data dir is empty');

    console.log('\nRESULT: ' + passed + ' passed, ' + failed + ' failed');
    process.exit(failed ? 1 : 0);
})().catch(e => { console.error('FATAL:', e); process.exit(2); });
