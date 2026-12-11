# PrivateNotepad — Review of the v3 proposal
_Reviewed against the current v2 code (README.md, api.php, app.js, index.html, style.css) and a quick GitHub prior-art scan._

**Verdict:** Good evolution. The layout (nav column + editor), themes, and "verify note" idea are sound, and
scoping directories to one level first is the right call. Two design decisions should be changed (§1, §2),
one subtle UX tension needs a deliberate model (§3), and there are gaps worth filling (§5).

---

## 1. "The server creates keys and an encrypted identity" — don't

This one line quietly kills the project's core value proposition. Today `api.php` is *dumb, blinded storage*:
the browser generates the 256-bit master key and **never sends it anywhere**.

If the server creates the key:

- The server knows (or can know) the key → it can decrypt everything → **not zero-knowledge anymore**.
- **PBKDF2 is a password-based KDF** — with no password there is nothing to derive from. Adding passwords
  means accounts, sessions, CSRF, resets: a much larger, different system. (PBKDF2 + AES-256-GCM already
  exists in v2 — correctly — for wrapping the exported `.npid` under a user-chosen passphrase. That's the
  right use of it.)
- The stated goal — "export identity, import on another computer" — is **already solved** by the v2 `.npid`
  flow, fully client-side. With server-created identity, import means the server can hand your key to anyone
  who proves account ownership: the server can always impersonate you.

**Recommendation:** keep client-side key generation. First-visit UX is identical: browser makes uid + key,
auto-creates a "Read me first" note, welcome text explains export/import. The only new server-side state is
the admin registry (§2) — metadata, not content.

(If server-side accounts are genuinely wanted, that's the Standard Notes / Notesnook model — server knows
who you are but can't read notes because the key derives from your password in the browser. Legitimate, but
a v4+ scope, not a tweak.)

## 2. "First user to connect becomes administrator" — fragile and dangerous

- It's a race you don't control: whoever hits the site first gets permanent admin. A stranger could hold the
  purge button over your notebook forever. They can't *read* your notes (zero-knowledge) but they can
  **delete them at any time, one click** — a standing DoS.
- One-click nuke with no guardrails.

**Better:** make it explicit, not accidental.

- On first visit ask "Register this identity as administrator?"; record the admin uid in a tiny server-side
  file (e.g. `data/admin.uid`). Later visitors are simply not admin. (Or an install-time config file.)
- Purge requires **typed confirmation** (type `PURGE`), not just a click.
- Server-side **audit log** (who purged, when, how many files) — metadata only, acceptable even here.
- Be honest in the UI: admin = a *janitor* that can delete others' ciphertext, never a reader.

## 3. Encrypted subject lines vs. the file manager — the metadata problem

Titles must be encrypted, but the left-hand tree has to *show* them. Two models:

| Model | How | Pros | Cons |
|---|---|---|---|
| A. Index-centric (v2's encrypted index, one per directory) | Index lists `{id,title,updated}` + subdirs `{id,name}` | Fast tree render | Index is load-bearing; desync/loss loses names unless blobs also carry them |
| **B. Blob-centric (recommended)** | Note blob = encrypted `{title,content,created,updated}`; directory = tiny encrypted metadata blob `{name,created}`. Server's *file listing* is structural truth; index = optional display cache | **Nothing is ever unrecoverable**; tree always rebuildable from filenames + decryption; index loss = slowness, not data loss | Deep tree decrypts a few tiny blobs (irrelevant at hobby scale) |

Build **B**, with a "rebuild view from server" repair button (diff listing vs. cache). It composes perfectly
with the "verify note" feature.

Also:

- **Never let the client choose server-side path names.** On-disk names stay random 16-hex IDs validated by
  the existing `ID_RE` regex — the path-traversal (`../`) defense, and it keeps the server dumb. User-chosen
  names live only inside encrypted metadata. The file manager is a *client-side* tree.
- **Keep the sharded layout** `data/<xx>/<uid>/…` instead of the proposal's flat `DATA/<user-identity>` —
  thousands of files in one directory is a real slowdown; sharding is what PrivateBin does and what v1 does.
  (Trivial: proposal says `DATA/`, code says `data/` — pick one.)
- **Future-proof the one-level limit cheaply:** give directory metadata a `parent` field now even though the
  UI allows one level. Nesting later = UI change, not migration.

## 4. UI notes

- **Left nav + right editor:** good. Collapse the left column to a drawer below ~768px or it's unusable on a phone.
- **Icon buttons with hints:** good. Inline SVG + `title` + `aria-label`; no icon fonts (they'd force
  loosening `style-src` in the strict CSP).
- **"Verify note":** keep — extend to show *both sides*: raw ciphertext exactly as the server holds it
  (with SHA-256 hash) and the decrypted plaintext, side by side. Proves the round trip. Add a "verify
  identity" variant that round-trip-tests the master key.
- **Themes:** CSS custom properties (current stylesheet is close), `prefers-color-scheme` default, manual
  toggle in `localStorage`, applied via `data-theme` on `<html>`. No inline styles; CSP stays strict.
- **First-visit instructions:** keep the welcome *panel* as canonical instructions (can't be deleted) and
  optionally also auto-create the note. If instructions live only in a note, one delete-click loses them.

## 5. Gaps the proposal doesn't mention

- **Autosave / unsaved-changes guard:** confirm before navigating away from a dirty note; `beforeunload`
  warning; ideally autosave (already on the v2 ideas list).
- **Two tabs, same note** → silent last-write-wins; at minimum compare `updated` and warn.
- **Delete = gone:** consider a "trash" directory (soft delete) — interacts with admin purge; decide deliberately.
- **"Export whole notebook"** as an encrypted archive — companion to identity export; makes admin purge less terrifying.
- **Per-user quota** (blob count/bytes) so one identity can't fill the disk. v1 caps per blob; extend to totals.
- **HTTPS requirement** — WebCrypto needs a secure context (README covers it; proposal should too).
- **XSS remains the killer:** build tree nodes with `textContent`/`createElement`, never `innerHTML` with
  decrypted content. Keep the strict CSP meta tag untouched.
- **Plaintext hygiene:** decrypted notes in memory only; never write them to `localStorage` (only uid + key).

## 6. GitHub scan — reinventing the wheel?

Quick scan (4 searches), closest matches:

| Project | What it is | Overlap |
|---|---|---|
| PrivateBin (PHP) | Zero-knowledge pastebin, same stack & trust model | Closest in *style*; one-shot pastes, no persistent notebook/folders |
| thooton/secure-notepad | Self-hosted notepad, encrypted server-side, TS client + Elixir server | Closest in *concept*; different stack, no folder tree |
| AESBin | Self-hosted encrypted *file manager*, server sees only ciphertext incl. filenames | Closest to the file-manager angle |
| sealnotes | Lightweight open-source encrypted notepad | Small-scale analogue |
| Notesnook / Standard Notes / Joplin / Cryptee | Mature E2EE note products; Notesnook & Standard Notes have self-hostable sync servers | "The wheel" — if this becomes a real product, these are it |

**Conclusion:** nothing matches the exact combination — vanilla PHP + JS, persistent zero-knowledge *notebook*,
client-generated identity, folder tree, passphrase-wrapped identity export. Not reinventing the wheel
*conceptually*: the pattern (encrypt in browser → server stores ciphertext → encrypted metadata) is
battle-tested by PrivateBin and the Standard Notes protocol. For a hobby/LAN project, building it is justified.

## 7. Creative additions

1. Verify note → extended per §4 (ciphertext + hash + plaintext round-trip proof).
2. Keyboard shortcuts: Ctrl+S (have), Ctrl+N new note, later Ctrl+F.
3. Full-text search over decrypted notes — trivial at hobby scale, big quality-of-life win.
4. Pinned notes at the top of each directory.
5. "Export notebook…" encrypted archive (§5).
6. Quota meter in the sidebar: "you use 1.2 MB of 50 MB".
7. Admin purge with typed confirmation + audit log (§2).
8. "Rebuild view" repair button (§3) — doubles as self-healing.
9. Optional later: markdown preview, PrivateBin-style burn-after-read sharing links, auto-lock after idle.

## 8. Suggested build order

1. **Phase 1 — shell:** layout (nav column + editor), light/dark themes, first-visit instructions note,
   welcome panel. *Crypto model unchanged.*
2. **Phase 2 — file manager:** blob-centric metadata model (§3-B), one-level directories, new/delete/rename,
   verify note, rebuild-view.
3. **Phase 3 — admin:** explicit first-run admin registration, purge with typed confirmation, audit log, quota.
4. **Phase 4 — polish:** autosave, search, trash, notebook export, nesting (the `parent` field is already there).

API-wise: clean extension of `api.php` — add a `dir` action (metadata blobs), keep `note`/`index`, keep the
ID regex validation and size caps throughout.
