# notseen — a zero-knowledge browser notepad

**Notes the server hasn't seen. Neither has the admin, nor anyone else.**

*(formerly PrivateNotepad — a hobby project, v3)*

A notepad in your browser where the server never sees your notes. Notes, 
their titles and folder names are encrypted **in the browser** with AES-256-GCM
(WebCrypto, PBKDF2-derived keys) before upload; the server stores only 
ciphertext blobs. Same trust model as (and inspired by) PrivateBin, but with persistent notes, an encrypted folder tree, pseudonymous identities you can export/import, and a whole-notebook encrypted backup.

- **No accounts, no database, no tracking** — one PHP file and flat files on disk
- **Your key never leaves the browser** — export a passphrase-encrypted `.npid`
  (identity) or `.npnb` (entire notebook) to move between machines
- **Identity management under your notes** — a button row below the note
  editor carries Export/Import identity, Export/Import Notebook,
  **Delete Identity** (this browser only; refused for the administrator)
  and **Purge All** (shown to the administrator only). These replaced the
  left-panel buttons; the nav panel is notes-and-folders only. A browser
  with no saved identity is asked up front: **create a new one** or
  **import** an exported identity — permanently, or *for this session
  only* (memory only; gone when the tab closes)
- **Verify any note** — see the exact ciphertext the server stores, beside its
  decrypted plaintext, with a SHA-256 of the blob
- **Purge-aware** — if an admin wipes storage, returning users are detected and
  started fresh automatically; every purge is audit-logged
- **No recovery, by design** — lose the passphrase and the ciphertext is
  mathematically unreachable. That is the point.
- **Tested** — 121 server-integration tests + 89 headless-browser UI assertions

**v3 over v2:** folder file-manager (one level deep), move/rename/delete,
verify-note (see the actual ciphertext the server stores), rebuild-view
self-heal, light/dark themes, autosave, title/content search, explicit
administrator registration + purge with typed confirmation and a server-side
audit log, per-user storage quota, and a `.npnb` full-notebook backup on top
of the existing `.npid` identity export.

## How it works

1. **First visit**: the app asks. **[Create a new identity]** generates a
   random 256-bit master key and a random 16-hex user id in this browser
   (`localStorage`); **[Import an identity]** loads an exported `.npid` —
   either **permanently** (id + key saved in this browser, survives reloads)
   or **for this session only** (in memory only; nothing is written, and a
   reload asks again). The key is never sent anywhere; the id is just a
   namespace label the server stores encrypted blobs under. A brand-new
   identity gets a "Read me first" note with instructions automatically (the
   text lives in `readmefirst.txt` and is fetched when the identity is created,
   so it can be edited without touching code), and
   the welcome screen offers the (one-time) administrator registration while
   the slot is free. The same question is asked after an admin purge or a
   wiped data directory, and after **Delete Identity**.
2. **Notes** — each note is encrypted as `{t: title, c: content, cr, up}` and
   uploaded as one blob. Folder names are encrypted the same way, in a tiny
   per-folder metadata blob.
3. **The file tree**: the *server's file listing is the structural truth*.
   An encrypted "index" blob is only a **display cache** (titles + folder
   names) so the tree renders without decrypting every note. If the cache is
   lost, desyncs, or you press the rebuild button, it is reconstructed from
   the listing by decrypting the blobs, nothing is ever unrecoverable.
4. **Identity export / import**: a passphrase-wrapped `.npid` file (PBKDF2-
   SHA256, 250k iterations + AES-256-GCM), handled entirely in the browser.
   The buttons live in the row below the note editor (the left-panel
   copies were removed).
   Importing offers two depths: **permanently** (id + key saved in
   `localStorage`) or **this session only** (memory only — for a one-off
   look; export before you leave to keep the notes). **Delete Identity**
   (editor row) removes the id + key + nickname from this browser and re-asks
   the create/import question. It never touches the server — the ciphertext
   stays, unreachable without the key — and it is refused for the
   administrator identity (an honour-system rule, like the rest of the
   no-account model: clearing site data by hand still works).
5. **Notebook backup**: new in v3, a ".npnb" file containing the identity
   **plus every note and folder**, sealed under a passphrase you choose.
   Importing it on another browser adopts that identity and restores the
   whole notebook. This is also your recovery plan if localStorage dies.

## Files

| File                  | Role                                             |
|-----------------------|--------------------------------------------------|
| `index.html`          | UI shell (nav column + editor), strict CSP       |
| `app.js`              | Frontend logic + WebCrypto; DOM-free storage core |
| `style.css`           | Two themes (light/dark) via CSS custom properties |
| `api.php`             | Backend: stores ciphertext blobs only            |
| `readmefirst.txt`     | "Read me first" welcome-note text, fetched at runtime when a new identity is created — edit it freely, no code changes needed |
| `data/`               | Runtime storage (see layout below)               |
| `tests/integration-test.js` | Node integration tests for the storage core |

## Storage layout (sharded like PrivateBin)

```
data/admin.uid                registered administrator's uid (metadata only)
data/audit.log                append-only admin action log (metadata only)
data/<xx>/<uid>/index         encrypted display cache (titles, folder names)
data/<xx>/<uid>/<nid>         one encrypted note blob (top level)
data/<xx>/<uid>/<did>/meta    encrypted folder metadata {name, created}
data/<xx>/<uid>/<did>/<nid>   encrypted note blob inside folder <did>
```

Every id on disk is a random 16-hex string the **client** generated; the
server only validates the shape (`[a-f0-9]{16}`) and never accepts
client-chosen path names, that is the path-traversal defence. User-chosen
names (note titles, folder names) exist only inside encrypted blobs.

## API

All requests carry `uid`; all payloads are base64 of `iv(12) || AES-GCM
ciphertext+tag`. Limits: 2 MB per note, 512 KB per index, 4 KB per folder
meta, 50 MB total per user (quota; the error is reported, uploads rejected).

| Method | Request                                        | Purpose                                   |
|--------|------------------------------------------------|-------------------------------------------|
| GET    | `api.php?action=tree&uid=…`                    | structural truth: note ids + folder ids + purge epoch + generation token |
| GET/POST | `?action=index&uid=…`                        | fetch / store the encrypted display cache  |
| GET    | `?action=note&uid=…&id=…&dir=…`                | fetch a note blob (`dir` empty = top level)|
| POST   | `?action=note&uid=…&id=…&dir=…` `{data}`       | store a note blob (quota-checked)          |
| DELETE | `?action=note&uid=…&id=…&dir=…`                | delete a note (idempotent)                 |
| GET    | `?action=dir&uid=…&id=…`                       | fetch folder metadata blob                 |
| POST   | `?action=dir&uid=…&id=…` `{data}`              | upsert folder metadata (create *or rename*)|
| DELETE | `?action=dir&uid=…&id=…`                       | delete folder **and everything inside**    |
| POST   | `?action=move&uid=…&id=…&from=…&to=…`          | move a note between top level and folders  |
| GET    | `?action=admin&uid=…`                          | `{adminRegistered, isAdmin}`               |
| POST   | `?action=admin&uid=…&register`                 | claim the admin slot (only while free)     |
| POST   | `?action=admin&uid=…&purge=preview`            | count what a purge would delete            |
| POST   | `?action=admin&uid=…&purge`                    | delete all other users' data (audit-logged)|

## Administrator / superuser

- The admin slot is **claimed once, on purpose**: while no administrator is
  registered, every visitor sees the offer on the welcome screen. Nobody
  inherits it by accident, and it cannot be claimed twice (409).
- An administrator gets a **Purge All** button in the row below the note
  editor (hidden from everyone else): a preview counts the other users and
  files, then deleting requires typing `PURGE`. Every purge (and every
  registration) is appended to `data/audit.log`.
- **Purged users start fresh automatically:** every real purge bumps a
  server-wide counter (`data/purge.epoch`) shipped with every tree response;
  each browser records the counter it last saw. When a non-admin user returns
  and the counter has advanced, their server-side data is provably gone — the
  app then wipes the stale local identity (id, key, nickname), explains what
  happened, and asks the create-or-import question like any other new
  browser (a re-imported identity even gets a heads-up that the server copy
  was purged — restore a `.npnb` backup to bring the notes back). The
  administrator is never reset by their own purge, and the reset is guarded
  by an empty tree, so a stale counter can never destroy a key that still
  has notes behind it.
- **A deleted data directory is caught too:** `rm -rf data/` takes
  `purge.epoch` with it, so the epoch alone cannot detect it. The server
  therefore also writes a one-time generation token (`data/server.id`) into
  the data directory and ships it with every tree response. Deleting the
  directory and coming back yields a *different* token, which the returning
  browser reads as "my notes are gone" and handles exactly like a purge.
  Browsers upgrading from the epoch-only build have no token recorded yet;
  for them a remembered epoch plus an empty tree is treated as the same
  signal (an empty tree means no notes were lost, so the worst case is one
  harmless identity reshuffle). Same two guards apply: never the administrator,
  never a non-empty tree.
- **What "admin" means here:** deletion only. The server is zero-knowledge,
  so an admin can never read anyone's notes — there is nothing to read.
- **Honest caveat:** with no accounts, the server cannot cryptographically
  verify the caller owns the admin key; the allowlist is an honour system.
  Anyone who learns the admin uid could call purge. The audit log makes
  abuse visible. Keep the instance on localhost/LAN/HTTPS accordingly.

## Export formats (both passphrase-sealed, PBKDF2-SHA256 250k + AES-256-GCM)

```json
.npid  { "magic": "PrivateNotepad-identity", "v": 1,
         "kdf": "PBKDF2-SHA256", "iter": 250000,
         "salt": "<b64>", "iv": "<b64>", "ct": "<b64 of {uid,key,nick,created}>" }

.npnb  { "magic": "PrivateNotepad-notebook", "v": 1, … ,
         "ct": "<b64 of {uid,key,nick,exported,dirs:[{id,meta,name}],notes:[{id,dir,data}>}" }

```

The `nick` field (your optional nickname — never sent to the server, used for
the “Welcome back, …” greeting) travels inside both exports; older files
without it import fine (no nickname).

A wrong passphrase fails the GCM tag — mistakes are *detected*, never
silently accepted. Store both files (with their passphrases) in a password
manager. There is no recovery anywhere else.

## Migration from v2

Drop-in: v2 note blobs (`{title, content}`) are detected and migrated
transparently on read; the old v1 index is simply rebuilt into the new v3
display cache on first load (one full decrypt pass). Existing data under
`data/<xx>/<uid>/` keeps working untouched.

## Setup

Requires PHP 8.x with the Apache module (the same install PrivateBin needs):

```bash
sudo apt update
sudo apt install -y php8.3 libapache2-mod-php8.3
sudo chown -R www-data:www-data /var/www/html/notseen/data
sudo systemctl restart apache2
```

Then browse to **http://localhost/notseen/**.

> `localhost` counts as a secure context, so WebCrypto works there. Over a
> plain-HTTP LAN IP, `crypto.subtle` is unavailable by design — use HTTPS for
> anything beyond localhost.

### Optional hardening

Ubuntu/Mint Apache ships `AllowOverride None` for `/var/www`, so the bundled
`data/.htaccess` is ignored unless you add a directory block (e.g. in
`/etc/apache2/conf-available/PrivateNotepad.conf`, then `sudo a2enconf PrivateNotepad.conf`):

```apache
<Directory /var/www/html/notseen/data>
    Require all denied
</Directory>
```

Without it, ciphertext blobs are still fetchable by URL — but only as opaque
ciphertext, and only by someone who knows the random user id.

## Troubleshooting

**`Save failed: Storage error: the server cannot create its data directory`** —
the web-server user cannot write inside the app folder (typically after
moving/deleting `data/`, or after redeploying the code with different
ownership). Diagnose with `/var/log/apache2/error.log` — the server now logs
the real cause (`PrivateNotepad: cannot create …`). Fix as a user with sudo
rights, whichever suits:

```bash
# A: hand data/ to the web-server user outright
sudo chown -R www-data:www-data /var/www/html/notseen/data
sudo setfacl -m u:www-data:rwx /var/www/html/notseen   # lets it recreate data/ if ever missing again

# B: ACLs only (what this box uses; no ownership changes, both humans and
#     the web server keep access, inheritance covers future files)
setfacl -m  u:www-data:rwx /var/www/html/notseen
setfacl -m  u:www-data:rwx /var/www/html/notseen/data
setfacl -d -m u:www-data:rwx,u:don:rwx /var/www/html/notseen/data
```

The app recreates `data/` and its `.htaccess` guard automatically on the next
request once it has permission. Note: deleting `data/` also removes the admin
registration, the audit log and the purge epoch — the next person to register
becomes administrator again. Notes themselves are unrecoverable from the
server (it only ever held ciphertext); restore from an exported `.npid`/`.npnb`
or start fresh. (Manual deletion of `data/` takes `purge.epoch` with it, so
returning browsers are **not** auto-reset in that case — only admin purges
are detected; see the Administrator section.)

Note: if `data/` is deleted and the app recreates it (self-heal), the fresh
directory is owned by the web-server user with mode 750 — the app keeps
working, but human maintenance access (listing/editing the files as your own
user) is lost until option B's ACL commands above are re-applied.

## Tests

`tests/integration-test.js` drives the DOM-free storage core of `app.js`
(same WebCrypto code paths as the UI) against throwaway `php -S` servers:

```bash
mkdir -p /tmp/pntest /tmp/pntest-quota
cp api.php /tmp/pntest/ && cp api.php /tmp/pntest-quota/
sed -i 's/50 \* 1024 \* 1024/1 * 1024 * 1024/' /tmp/pntest-quota/api.php   # tiny quota
rm -rf /tmp/pntest/data /tmp/pntest-quota/data
(cd /tmp/pntest && php -S 127.0.0.1:8087 &) ; (cd /tmp/pntest-quota && php -S 127.0.0.1:8088 &)
node tests/integration-test.js        # expects 121 passed, 0 failed
```

Covered: crypto roundtrips + tamper detection, passphrase sealing, v2 blob
migration, index-cache rebuild on desync, folders/move/rename, admin
registration (one-time, 409 on reuse), purge (403 for non-admins, preview,
audit log, own-data survival), purge-epoch accounting (preview never advances
it, purge does) and the client-side fresh-start logic (stale epoch + empty
tree + non-admin ⇒ identity wiped and regenerated; admin exempt; guard against
resetting a key that still has notes), full `.npnb` backup→restore cycle under
a new identity, permanent-vs-session-only identity-import semantics, and
quota rejection.

### UI tests (real browser)

`tests/ui-test.js` drives a headless Firefox against a throwaway instance via
Playwright and writes screenshots to `tests/shots/` for visual inspection:
first visit through the new-user gate (create vs import, Esc-blocked) +
nickname prompt (new AND pre-existing identities) + welcome note, admin
registration + welcome-screen acknowledgement + Purge All appearing in the
editor row, the identity button row below the note, folder create/expand,
buttonless editor (autosave only), verify dialog, move, title/content
search, both themes, purge-dialog wiring, reload persistence
(“Welcome back, …”), a real two-user admin purge after which the purged
user's browser is asked create-or-import again, session-only and permanent
identity imports through the gate, Delete Identity for a non-admin
(second/third browser contexts), mobile drawer — 89 assertions including
"zero console/page errors".

```bash
# one-time: install Playwright + its Firefox build (no root needed)
mkdir -p ~/pn-uitest && cd ~/pn-uitest && npm init -y \
  && npm i playwright && npx playwright install firefox

# point a throwaway web root at a COPY of the code, serve it, then:
node tests/ui-test.js        # expects 89 passed, 0 failed
```

`tests/public-smoke.js` is the same idea aimed at a **public deployment**
(`PN_URL` overrides the target, default `https://sgit.com/notseen/`):
16 assertions covering first visit + nickname prompt, autosave over HTTPS,
verify dialog, reload greeting, admin-slot hygiene (it never registers — the
slot is left for the owner), search, theme, mobile drawer and console
hygiene. It creates one throwaway identity per run; remove it with the
admin's purge button or the hosting file manager.

Note: the tree-open assertion uses `dispatchEvent('click')` rather than a
coordinate click. In this headless setup Playwright's coordinate resolution can
dispatch at a stale row centre even though `elementFromPoint` and the row boxes
are provably correct at click time (real browsers hit-test the live layout, so
users are unaffected); the app handler is what the test exercises.

## Honest caveats (inherent to the model)

- **XSS is the killer:** any injected script can read `localStorage`. Hence
  the strict CSP; add no third-party scripts. Tree rows are built with
  `textContent` — never inject decrypted content as HTML.
- **Key loss = data loss:** clearing site data deletes the key; the server
  cannot recover notes. Export (`.npid` / `.npnb`) *before* clearing anything.
- **Metadata:** the server sees the pseudonymous id, blob sizes, and
  timestamps — and how many folders you have (not their names).
- **No rate limiting or accounts** — possession of the localStorage key *is*
  the proof of identity; the admin allowlist is an honour system (above).
- **Delete is delete:** no trash. Confirmed deletes remove the blob for good.

## v4 ideas (still open)

Nested folders (the data model already tolerates them — deepen the server
listing recursion + a tree UI), trash/undo, note sharing links (burn-after-read,
PrivateBin-style), full-text search ranking, merge-on-import, rate limiting.
