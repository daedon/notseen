# notseen — GitHub listing draft

## Repository name
notseen

## About / description (GitHub "About" field)
Zero-knowledge notepad: notes, titles and folder names encrypted with AES-256-GCM
in your browser before upload. The server stores only ciphertext — it hasn't seen
your notes, and neither has the admin.

(233 characters — fits GitHub's 350-char limit.)

## Website/tagline
notseen — notes the server hasn't seen.

## Suggested topics
zero-knowledge, encryption, aes-256-gcm, pbkdf2, notepad, privacy, self-hosted,
php, vanilla-js, webcrypto, e2e-encryption, no-database

## README header (replaces the current top section)

# notseen — a zero-knowledge browser notepad

**Notes the server hasn't seen. Neither has the admin, nor anyone else.**

A notepad in your browser where the server never sees your notes. Notes — and
their titles and folder names — are encrypted **in the browser** with AES-256-GCM
(WebCrypto, PBKDF2-derived keys) before upload; the server stores only opaque
ciphertext blobs. Same trust model as PrivateBin, but with persistent notes,
an encrypted folder tree, pseudonymous identities you can export/import, and a
whole-notebook encrypted backup.

- **No accounts, no database, no tracking** — one PHP file and flat files on disk
- **Your key never leaves the browser** — export a passphrase-encrypted `.npid`
  (identity) or `.npnb` (entire notebook) to move between machines
- **Verify any note** — see the exact ciphertext the server stores, beside its
  decrypted plaintext, with a SHA-256 of the blob
- **Purge-aware** — if an admin wipes storage, returning users are detected and
  started fresh automatically; every purge is audit-logged
- **No recovery, by design** — lose the passphrase and the ciphertext is
  mathematically unreachable. That is the point.
- **Tested** — 105 server-integration tests + 55 headless-browser UI assertions

## Notes on the rename
- Current H1 is "PrivateNotepad — a zero-knowledge browser notepad (v3, hobby project)".
  Suggested: "notseen — a zero-knowledge browser notepad". Keep "PrivateNotepad"
  as a former-name line if you want continuity: "formerly PrivateNotepad".
- Server app dir is now ~/public_html/sgit.com/notseen (was .../pn, formerly
  .../PrivateNotepad); the local repo dir is /var/www/html/notseen.
- Before claiming: check github.com/search?q=notseen&type=repositories and
  grab github.com/notseen if the org/user name is free.
