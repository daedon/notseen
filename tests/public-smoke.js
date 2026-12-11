'use strict';
/* PrivateNotepad — public-deployment smoke test (Playwright + Firefox).
 * Runs against a PUBLIC instance (default https://sgit.com/PrivateNotepad/,
 * override with PN_URL). Read-mostly: it creates ONE throwaway identity and
 * one note so the whole flow (identity -> nickname -> autosave -> verify ->
 * reload) is exercised over the wire. It NEVER registers as administrator —
 * the slot is left for the real owner. Clean up the throwaway with the
 * admin's "Purge all other users…" or the hosting file manager.
 *
 * Usage:  node tests/public-smoke.js            (targets sgit.com)
 *         PN_URL=http://127.0.0.1:8087/ node tests/public-smoke.js
 */
let playwright;
try { playwright = require('playwright'); }
catch {
    playwright = require(require('path').join(
        process.env.HOME || '.', 'pn-uitest', 'node_modules', 'playwright'));
}
const { firefox } = playwright;
const fs = require('fs');
const path = require('path');

const URL = process.env.PN_URL || 'https://sgit.com/PrivateNotepad/';
const SHOTS = path.join(__dirname, 'shots-public');
fs.mkdirSync(SHOTS, { recursive: true });

let passed = 0, failed = 0;
function ok(cond, label) {
    if (cond) { passed++; console.log('  PASS  ' + label); }
    else { failed++; console.log('  FAIL  ' + label); }
}
const shot = (page, name) => page.screenshot({ path: path.join(SHOTS, name) });

(async () => {
    const browser = await firefox.launch();
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const page = await ctx.newPage();
    const errors = [];
    page.on('console', m => { if (m.type() === 'error') errors.push(m.text().slice(0, 200)); });
    page.on('pageerror', e => errors.push('PAGEERROR: ' + e.message.slice(0, 200)));

    console.log('== 1. load + first visit (fresh identity, ' + URL + ') ==');
    await page.goto(URL, { timeout: 30000 });
    await page.waitForSelector('#dlgPrompt[open]', { timeout: 30000 });
    ok(/nickname/i.test(await page.textContent('#promptMsg')), 'nickname prompt shown on first visit');
    await page.fill('#promptInput', 'Smoke');
    await page.click('#promptOk');
    await page.waitForFunction(() => /New identity/.test(document.getElementById('status').textContent), { timeout: 30000 });
    await page.waitForSelector('#editor:not([hidden])', { timeout: 15000 });
    ok((await page.inputValue('#title')) === 'Read me first', 'welcome note auto-created over HTTPS');
    const uid = await page.evaluate(() => localStorage.getItem('privateNotepad_uid'));
    console.log('  (throwaway identity on the public server: ' + uid + ')');

    console.log('== 2. buttonless editor + autosave ==');
    ok(await page.locator('#save').count() === 0 && await page.locator('#del').count() === 0,
        'no Save/Delete buttons in the editor');
    await page.click('#btnNewNote');
    await page.waitForSelector('#editor:not([hidden])');
    await page.fill('#title', 'Public smoke note');
    await page.fill('#content', 'written by the smoke test — safe to purge');
    await page.locator('.trow', { hasText: 'Public smoke note' }).first().waitFor({ timeout: 20000 });
    ok(true, 'autosave uploaded the note (tree row appeared)');
    ok(/saved/.test(await page.textContent('#savestate')), 'save state shows saved');

    console.log('== 3. verify dialog ==');
    await page.click('#btnVerify');
    await page.waitForSelector('#dlgVerify[open]');
    const raw = await page.textContent('#verifyRaw');
    const plain = await page.textContent('#verifyPlain');
    ok(raw.length > 20 && !raw.includes('smoke test'), 'server side shows ciphertext, not plaintext');
    ok(plain.includes('smoke test'), 'plaintext decrypts locally');
    await shot(page, 'pub-01-verify.png');
    await page.click('#verifyClose');

    console.log('== 4. reload: welcome back ==');
    await page.reload();
    await page.waitForFunction(() => /Ready/.test(document.getElementById('status').textContent), { timeout: 30000 });
    const greet = await page.textContent('#welcomeGreet');
    ok(greet === 'Welcome back, Smoke', 'greeting after reload (' + greet + ')');
    await shot(page, 'pub-02-welcome.png');

    console.log('== 5. admin slot untouched ==');
    const adm = await page.evaluate(() => api('GET', { action: 'admin' }));
    ok(typeof adm.adminRegistered === 'boolean', 'admin state queryable (registered=' + adm.adminRegistered + ')');
    ok(adm.isAdmin === false, 'smoke test did NOT claim the admin slot');
    const offerVisible = await page.locator('#adminoffer').isVisible();
    ok(offerVisible === !adm.adminRegistered,
        'welcome screen matches server state (admin offer ' + (offerVisible ? 'shown' : 'hidden') + ')');
    ok(!(await page.locator('#adminack').isVisible()), 'no admin acknowledgement for a non-admin');

    console.log('== 6. search + theme + mobile ==');
    await page.fill('#search', 'smoke');
    await page.waitForTimeout(400);
    ok((await page.locator('.trow', { hasText: 'Public smoke note' }).count()) >= 1, 'title search finds the note');
    await page.fill('#search', '');
    const t0 = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
    await page.click('#themeToggle');
    await page.waitForFunction(b => document.documentElement.getAttribute('data-theme') !== b, t0, { timeout: 5000 });
    ok(true, 'theme toggles on the public host');
    await page.setViewportSize({ width: 390, height: 844 });
    await page.reload();
    await page.waitForFunction(() => document.getElementById('status').textContent.length > 3, { timeout: 30000 });
    await page.click('#navToggle');
    await page.waitForSelector('body.nav-open', { timeout: 5000 });
    ok(true, 'mobile drawer opens');
    await shot(page, 'pub-03-mobile.png');

    console.log('== 7. console hygiene ==');
    ok(errors.length === 0, 'no console/page errors' + (errors.length ? ':\n    ' + errors.join('\n    ') : ''));

    await browser.close();
    console.log('\nRESULT: ' + passed + ' passed, ' + failed + ' failed');
    console.log('CLEANUP: throwaway identity ' + uid + ' — remove via the admin\'s '
        + '"Purge all other users…" button or the hosting file manager.');
    process.exit(failed ? 1 : 0);
})().catch(e => { console.error('FATAL:', e); process.exit(2); });
