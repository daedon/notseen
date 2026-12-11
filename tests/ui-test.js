'use strict';
/* PrivateNotepad v3 — browser UI walkthrough (Playwright + Firefox).
 * Runs against the ISOLATED test instance at http://127.0.0.1:8087/
 * (never the live Apache instance). Screenshots land in ./shots/.
 */
/* Playwright resolves from the nearest node_modules; if this file was copied
   out of the directory where playwright is installed, fall back to it. */
let playwright;
try { playwright = require('playwright'); }
catch {
    playwright = require(require('path').join(
        process.env.HOME || '.', 'pn-uitest', 'node_modules', 'playwright'));
}
const { firefox } = playwright;
const fs = require('fs');
const path = require('path');

const SHOTS = path.join(__dirname, 'shots');
fs.mkdirSync(SHOTS, { recursive: true });
const URL = 'http://127.0.0.1:8087/';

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
    const consoleErrors = [];
    page.on('console', m => { if (m.type() === 'error') consoleErrors.push(m.text().slice(0, 200)); });
    page.on('pageerror', e => consoleErrors.push('PAGEERROR: ' + e.message.slice(0, 200)));

    /* ---- 1. first visit: identity + welcome note ---- */
    console.log('== 1. first visit ==');
    await page.goto(URL);
    /* first-visit flow: the nickname prompt appears once the welcome note is
       open — the "New identity" status line only comes AFTER it is answered,
       so handle the dialog first. */
    await page.waitForSelector('#dlgPrompt[open]', { timeout: 25000 });
    await shot(page, '00-nickname-prompt.png');
    ok(/pick a nickname/i.test(await page.textContent('#promptTitle'))
        && /nickname/i.test(await page.textContent('#promptMsg')),
        'first visit asks for a nickname (titled "Please pick a nickname")');
    await page.fill('#promptInput', 'Ada');
    await page.click('#promptOk');
    await page.waitForFunction(() => localStorage.getItem('privateNotepad_nick') === 'Ada', { timeout: 5000 });
    ok(true, 'nickname stored locally');
    await page.waitForFunction(() => {
        const s = document.getElementById('status');
        return s && /New identity|Ready/.test(s.textContent);
    }, { timeout: 25000 });
    await page.waitForSelector('#editor:not([hidden])', { timeout: 15000 });
    const titleVal = await page.inputValue('#title');
    ok(titleVal === 'Read me first', 'welcome note auto-created and opened (title: ' + JSON.stringify(titleVal) + ')');
    ok((await page.locator('.trow', { hasText: 'Read me first' }).count()) >= 1, 'tree lists the welcome note');
    await shot(page, '01-first-visit.png');

    /* ---- 2. home link -> welcome screen + admin offer ---- */
    console.log('== 2. welcome screen / admin offer ==');
    await page.click('#homeLink');
    await page.waitForSelector('#welcome:not([hidden])');
    const greet = await page.textContent('#welcomeGreet');
    ok(greet === 'Welcome, Ada', 'greeting uses the nickname from the first-visit prompt (' + greet + ')');
    ok(await page.locator('#adminoffer').isVisible(), 'admin offer visible while no admin registered');
    await shot(page, '02-welcome-admin-offer.png');

    /* ---- 3. register as administrator ---- */
    console.log('== 3. admin registration ==');
    await page.click('#btnRegister');
    await page.waitForSelector('#dlgConfirm[open]');
    await page.click('#confirmOk');
    await page.waitForFunction(() => /now the administrator/i.test(document.getElementById('status').textContent), { timeout: 10000 });
    ok(await page.locator('#adminbox').isVisible(), 'admin box visible in nav after registration');
    ok(await page.locator('#adminack').isVisible(), 'welcome screen acknowledges the administrator');
    await shot(page, '03-admin-registered.png');

    /* ---- 4. new folder ---- */
    console.log('== 4. folders ==');
    await page.click('#btnNewDir');
    await page.waitForSelector('#dlgPrompt[open]');
    await page.fill('#promptInput', 'Recipes');
    await page.click('#promptOk');
    await page.locator('.trow.dir', { hasText: 'Recipes' }).first().waitFor({ timeout: 10000 });
    ok(true, 'folder "Recipes" created and shown in tree');
    await shot(page, '04-folder.png');

    /* ---- 5. note inside folder + autosave ----
       (newDir already selects AND expands the folder — do not click it again,
       that would collapse the branch) */
    console.log('== 5. note + autosave ==');
    await page.click('#btnNewNote');                     // goes into selected folder
    await page.waitForSelector('#editor:not([hidden])');
    const where = await page.textContent('#whereami');
    ok(where.includes('Recipes'), 'new note targets the selected folder (' + where + ')');
    ok(await page.locator('#save').count() === 0 && await page.locator('#del').count() === 0,
        'editor has no Save/Delete buttons (autosave + navigator delete icon)');
    await page.fill('#title', 'Pasta');
    await page.fill('#content', '1. Boil water.\n2. Add pasta.\n3. Do not tell the server.');
    await page.locator('.trow', { hasText: 'Pasta' }).first().waitFor({ timeout: 15000 }); // appears only after save
    ok(true, 'autosave uploaded the note (tree row appeared without clicking Save)');
    const savestate = await page.textContent('#savestate');
    ok(/saved/.test(savestate), 'save state indicator shows saved (' + savestate + ')');
    await page.keyboard.press('Control+s');
    await page.waitForFunction(() => /No pending changes/i.test(document.getElementById('status').textContent), { timeout: 5000 });
    ok(true, 'Ctrl+S with nothing pending reports that instead of re-uploading');
    await shot(page, '05-autosaved-note.png');

    /* ---- 5b. [+ New note] button below the note ----
       Ctrl+N is trapped by every browser (it opens a new tab and a page
       cannot cancel it), so new notes also have a real, labelled button. */
    console.log('== 5b. bottom [+ New note] button ==');
    await page.click('#btnNewNoteBottom');
    await page.waitForFunction(() => document.getElementById('title').value === ''
        && document.activeElement === document.getElementById('title'), { timeout: 5000 });
    ok(true, '[+ New note] opens a fresh blank note with the title focused');
    ok(/top level/.test(await page.textContent('#whereami')), 'bottom-button note starts at the top level');
    await page.fill('#title', 'Bread');
    await page.locator('.trow', { hasText: 'Bread' }).first().waitFor({ timeout: 15000 });
    ok(true, 'bottom-button note autosaves into the tree');
    await shot(page, '05b-new-note-button.png');
    await page.locator('.trow', { hasText: 'Pasta' }).first().click();   // re-open Pasta for section 6
    await page.waitForFunction(() => document.getElementById('title').value === 'Pasta', { timeout: 5000 });

    /* ---- 6. verify dialog ---- */
    console.log('== 6. verify note ==');
    await page.click('#btnVerify');
    await page.waitForSelector('#dlgVerify[open]');
    const rawText = await page.textContent('#verifyRaw');
    const plainText = await page.textContent('#verifyPlain');
    const metaText = await page.textContent('#verifyMeta');
    ok(rawText.length > 20 && !rawText.includes('Boil water'), 'server side shows ciphertext, not plaintext');
    ok(plainText.includes('Boil water'), 'plaintext side decrypts to the note');
    ok(/SHA-256 [a-f0-9]{64}/.test(metaText), 'meta line shows byte size + SHA-256 of the blob');
    await shot(page, '06-verify.png');
    await page.click('#verifyClose');

    /* ---- 7. move out and back ---- */
    console.log('== 7. move ==');
    await page.selectOption('#moveto', '');
    await page.waitForFunction(() => /moved to the top level/i.test(document.getElementById('status').textContent), { timeout: 10000 });
    ok(true, 'note moved to top level');
    const dirVal = await page.$eval('#moveto', sel => [...sel.options].find(o => o.textContent.includes('Recipes')).value);
    await page.selectOption('#moveto', dirVal);
    await page.waitForFunction(() => /moved to folder/i.test(document.getElementById('status').textContent), { timeout: 10000 });
    ok(true, 'note moved back into folder');
    await shot(page, '07-moved.png');

    /* ---- 8. search ---- */
    console.log('== 8. search ==');
    await page.fill('#search', 'pasta');
    await page.waitForTimeout(300);
    ok((await page.locator('.trow', { hasText: 'Pasta' }).count()) >= 1, 'title search finds the note');
    await shot(page, '08-search-title.png');
    await page.check('#searchContent');
    await page.waitForFunction(() => /Decrypted/.test(document.getElementById('status').textContent), { timeout: 15000 });
    await page.fill('#search', 'do not tell');
    await page.waitForTimeout(300);
    ok((await page.locator('.trow', { hasText: 'Pasta' }).count()) >= 1, 'content search finds it by body text');
    await page.fill('#search', 'zzzznope');
    await page.waitForTimeout(300);
    ok((await page.locator('.tremsg', { hasText: 'No matches' }).count()) >= 1, 'no-match message shown');
    await page.fill('#search', '');
    await page.waitForTimeout(200);

    /* ---- 9. theme toggle (theme-agnostic: headless Firefox may start in light) ---- */
    console.log('== 9. themes ==');
    const theme0 = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
    ok(theme0 === 'dark' || theme0 === 'light', 'theme initialised from system preference (' + theme0 + ')');
    await page.click('#themeToggle');
    const theme1 = await page.waitForFunction(
        b => { const t = document.documentElement.getAttribute('data-theme'); return t !== b ? t : null; },
        theme0, { timeout: 5000 }).then(h => h.jsonValue());
    ok(theme1 === (theme0 === 'dark' ? 'light' : 'dark'), 'toggle switches ' + theme0 + ' -> ' + theme1);
    if ((await page.evaluate(() => document.documentElement.getAttribute('data-theme'))) !== 'light') {
        await page.click('#themeToggle');   // make sure we screenshot the light theme
        await page.waitForFunction(() => document.documentElement.getAttribute('data-theme') === 'light', { timeout: 5000 });
    }
    await shot(page, '09-light-theme.png');
    ok(true, 'light theme screenshot captured');
    const cur = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
    if (cur !== theme0) await page.click('#themeToggle');   // land back on the original theme
    await page.waitForFunction(b => document.documentElement.getAttribute('data-theme') === b,
        theme0, { timeout: 5000 });
    ok(true, 'ends back on the original theme');

    /* ---- 10. purge dialog wiring (isolated server — safe to open) ---- */
    console.log('== 10. purge dialog ==');
    await page.click('#btnPurge');
    await page.waitForSelector('#dlgPurge[open]');
    await page.waitForFunction(() => !/Counting/.test(document.getElementById('purgeStats').textContent), { timeout: 10000 });
    const stats = await page.textContent('#purgeStats');
    ok(/No other users/.test(stats), 'purge preview loaded (' + stats.slice(0, 50) + '…)');
    ok(await page.locator('#purgeGo').isDisabled(), 'purge button disabled before typing PURGE');
    await page.fill('#purgeConfirm', 'PURGE');
    ok(!(await page.locator('#purgeGo').isDisabled()), 'purge button arms after typing PURGE');
    await shot(page, '10-purge-dialog.png');
    await page.click('#purgeX');
    await page.waitForFunction(() => !document.getElementById('dlgPurge').open, { timeout: 5000 });
    ok(true, 'the ✕ button closes the purge dialog');
    await page.click('#btnPurge');
    await page.waitForSelector('#dlgPurge[open]');
    ok(true, 'purge dialog reopens cleanly after ✕');
    await page.click('#purgeCancel');

    /* ---- 11. reload: persistence + decrypt round trip ---- */
    console.log('== 11. reload persistence ==');
    await page.reload();
    await page.waitForFunction(() => /Ready/.test(document.getElementById('status').textContent), { timeout: 20000 });
    const greet2 = await page.textContent('#welcomeGreet');
    ok(greet2 === 'Welcome back, Ada', 'greeting after reload: "Welcome back, Ada" (' + greet2 + ')');
    ok(await page.locator('#adminack').isVisible(), 'administrator acknowledgement survives reload');
    await page.locator('.trow.dir', { hasText: 'Recipes' }).first().waitFor({ timeout: 10000 });
    ok(true, 'folder still listed after reload (index cache path)');
    await page.click('.trow.dir');                       // expand
    await page.waitForTimeout(350);   // let the hover-reflow (folder row grows when hovered) settle
    await page.locator('.trow', { hasText: 'Pasta' }).first().waitFor({ timeout: 10000 });
    await page.evaluate(() => {
        window.__clicks = [];
        document.addEventListener('click', e => {
            window.__clicks.push({
                target: (e.target.className || e.target.tagName) + ' :: ' +
                    (e.target.textContent || '').slice(0, 20),
                clientY: Math.round(e.clientY),
                rows: [...document.querySelectorAll('.trow')].map(r => {
                    const b = r.getBoundingClientRect();
                    return r.textContent.slice(0, 12) + '@' + Math.round(b.y) + '-' + Math.round(b.y + b.height);
                }),
                treeY: Math.round(document.getElementById('tree').getBoundingClientRect().y),
                searchY: Math.round(document.getElementById('search').getBoundingClientRect().y),
            });
        }, true);
    });
    const under = await page.evaluate(() => {
        const pasta = [...document.querySelectorAll('.trow')].find(r => r.textContent.includes('Pasta'));
        if (!pasta) return 'no Pasta row in DOM';
        const b = pasta.getBoundingClientRect();
        const el = document.elementFromPoint(b.x + b.width / 2, b.y + b.height / 2);
        return 'elementFromPoint at Pasta-row center: ' +
            (el ? (el.className || el.tagName) + ' :: ' + (el.textContent || '').slice(0, 25) : 'null');
    });
    try {
        /* NOTE: dispatchEvent rather than a coordinate click — in this headless
           setup Playwright's coordinate resolution can dispatch at a stale row
           centre (verified: elementFromPoint and row boxes are correct at click
           time; real browsers click the live layout). The app handler is what
           we are testing here. */
        await page.locator('.trow', { hasText: 'Pasta' }).first().dispatchEvent('click');
        await page.waitForSelector('#editor:not([hidden])', { timeout: 10000 });
        const content = await page.inputValue('#content');
        ok(content.includes('Boil water'), 'note content decrypts intact after reload');
    } catch (e) {
        const st = await page.textContent('#status');
        const rows = await page.locator('.trow').allTextContents();
        const clicks = await page.evaluate(() => window.__clicks);
        ok(false, 'open note after reload FAILED — status: [' + st + ']\n      rows: ' + JSON.stringify(rows)
            + '\n      clicks received: ' + JSON.stringify(clicks)
            + '\n      ' + under
            + '\n      consoleErrors: ' + JSON.stringify(consoleErrors.slice(-3)));
    }
    await shot(page, '11-after-reload.png');

    /* ---- 11b. pre-existing identity without a nickname gets asked once ---- */
    console.log('== 11b. pre-existing identity nickname prompt ==');
    await page.evaluate(() => {
        localStorage.removeItem('privateNotepad_nick');
        localStorage.removeItem('privateNotepad_nickAsked');
    });
    await page.reload();
    await page.waitForFunction(() => /Ready/.test(document.getElementById('status').textContent), { timeout: 20000 });
    await page.waitForSelector('#dlgPrompt[open]', { timeout: 15000 });
    ok(true, 'identity created before the feature still gets asked (regression)');
    await page.fill('#promptInput', 'Grace');
    await page.click('#promptOk');
    await page.waitForFunction(() => /Nickname saved/i.test(document.getElementById('status').textContent), { timeout: 5000 });
    const greet3 = await page.textContent('#welcomeGreet');
    ok(greet3 === 'Welcome back, Grace', 'nickname applies to a pre-existing identity (' + greet3 + ')');
    await page.reload();
    await page.waitForFunction(() => /Ready/.test(document.getElementById('status').textContent), { timeout: 20000 });
    let nagged = true;
    try { await page.waitForSelector('#dlgPrompt[open]', { timeout: 4000 }); nagged = false; } catch { /* good */ }
    ok(nagged, 'an answered identity is not asked again');

    /* ---- 11c. admin purge -> the purged user starts fresh ----
       A second browser context = a second user ("Victor"). The admin page
       purges; on Victor's next visit the app must notice the advanced purge
       epoch, wipe his stale local identity and boot as a brand-new visitor. */
    console.log('== 11c. purge -> returning user starts fresh ==');
    const ctxB = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const pageB = await ctxB.newPage();
    await pageB.goto(URL);
    await pageB.waitForSelector('#dlgPrompt[open]', { timeout: 25000 });
    await pageB.fill('#promptInput', 'Victor');
    await pageB.click('#promptOk');
    await pageB.waitForSelector('#editor:not([hidden])', { timeout: 25000 });
    const uidB = await pageB.evaluate(() => localStorage.getItem('privateNotepad_uid'));
    ok(/^[a-f0-9]{16}$/.test(uidB || ''), 'second user (Victor) has an identity');

    await page.click('#btnPurge');
    await page.waitForSelector('#dlgPurge[open]');
    await page.waitForFunction(() => !/Counting/.test(document.getElementById('purgeStats').textContent), { timeout: 10000 });
    ok(/1 other user/.test(await page.textContent('#purgeStats')), 'purge preview counts Victor');
    await page.fill('#purgeConfirm', 'PURGE');
    await page.click('#purgeGo');
    await page.waitForFunction(() => /Purge complete/.test(document.getElementById('status').textContent), { timeout: 15000 });
    ok(true, 'admin purge executed');
    await page.click('#purgeCancel');
    await page.waitForFunction(() => !document.getElementById('dlgPurge').open, { timeout: 5000 });

    /* Victor comes back — same browser profile, so his stale localStorage
       (old uid + key + nickname) is still sitting there. */
    await pageB.reload();
    await pageB.waitForSelector('#dlgPrompt[open]', { timeout: 25000 });
    const uidB2 = await pageB.evaluate(() => localStorage.getItem('privateNotepad_uid'));
    ok(uidB2 && uidB2 !== uidB, 'returning purged user got a brand-new identity (old one wiped)');
    await pageB.fill('#promptInput', 'Victor2');
    await pageB.click('#promptOk');
    await pageB.waitForFunction(() => /purged the server/i.test(document.getElementById('status').textContent), { timeout: 20000 });
    ok(true, 'status explains the admin purge and the fresh start');
    await pageB.waitForSelector('#editor:not([hidden])', { timeout: 15000 });
    ok((await pageB.inputValue('#title')) === 'Read me first', 'a fresh welcome note was created for the new identity');
    await shot(pageB, '13-purged-fresh-start.png');
    await ctxB.close();

    /* ---- 12. mobile drawer ---- */
    console.log('== 12. mobile layout ==');
    await page.setViewportSize({ width: 390, height: 844 });
    await page.reload();
    await page.waitForFunction(() => document.getElementById('status').textContent.length > 3, { timeout: 20000 });
    await page.click('#navToggle');
    await page.waitForSelector('body.nav-open', { timeout: 5000 });
    await page.waitForTimeout(350);   // let the drawer slide in before the screenshot
    await shot(page, '12-mobile-drawer.png');
    ok(true, 'drawer opens on mobile');
    await page.click('#navoverlay', { position: { x: 350, y: 500 } });  // tap the visible scrim, right of the drawer
    await page.waitForFunction(() => !document.body.classList.contains('nav-open'), { timeout: 5000 });
    ok(true, 'overlay click closes drawer');

    /* ---- 12b. manual ./data delete -> returning user starts fresh ----
       A manual delete takes purge.epoch with it, so the server also ships a
       per-generation token (data/server.id). Deleting the whole data dir and
       coming back must look like a reset even though no purge happened.
       Uses its own context so the wipe cannot disturb Ada's session above. */
    console.log('== 12b. manual data-dir delete -> fresh start ==');
    const ctxC = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const pageC = await ctxC.newPage();
    pageC.on('console', m => { if (m.type() === 'error') consoleErrors.push(m.text().slice(0, 200)); });
    pageC.on('pageerror', e => consoleErrors.push('PAGEERROR: ' + e.message.slice(0, 200)));
    await pageC.goto(URL);
    await pageC.waitForSelector('#dlgPrompt[open]', { timeout: 25000 });
    await pageC.fill('#promptInput', 'Vic');
    await pageC.click('#promptOk');
    await pageC.waitForSelector('#editor:not([hidden])', { timeout: 25000 });
    const uidC = await pageC.evaluate(() => localStorage.getItem('privateNotepad_uid'));
    ok(/^[a-f0-9]{16}$/.test(uidC || ''), 'third user (Vic) has an identity');
    ok(await pageC.evaluate(() => !!localStorage.getItem('privateNotepad_serverId')),
        'browser recorded the server generation token');

    fs.rmSync('/tmp/pntest/data', { recursive: true, force: true });   // the manual test reset
    await pageC.reload();
    await pageC.waitForSelector('#dlgPrompt[open]', { timeout: 25000 });
    const uidC2 = await pageC.evaluate(() => localStorage.getItem('privateNotepad_uid'));
    ok(uidC2 && uidC2 !== uidC, 'manual wipe detected => brand-new identity (old one wiped)');
    await pageC.fill('#promptInput', 'Vic2');
    await pageC.click('#promptOk');
    await pageC.waitForFunction(() => /wiped or reinitialised/i.test(document.getElementById('status').textContent), { timeout: 20000 });
    ok(true, 'status explains the server reset and the fresh start');
    await pageC.waitForSelector('#editor:not([hidden])', { timeout: 15000 });
    ok((await pageC.inputValue('#title')) === 'Read me first', 'a fresh welcome note was created after the manual wipe');
    await shot(pageC, '14-manual-wipe-fresh-start.png');
    await ctxC.close();

    /* ---- 13. console hygiene ---- */
    console.log('== 13. console ==');
    ok(consoleErrors.length === 0, 'no console/page errors' + (consoleErrors.length ? ':\n    ' + consoleErrors.join('\n    ') : ''));

    await browser.close();
    console.log('\nRESULT: ' + passed + ' passed, ' + failed + ' failed');
    process.exit(failed ? 1 : 0);
})().catch(e => { console.error('FATAL:', e); process.exit(2); });
