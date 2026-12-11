<?php
declare(strict_types=1);
/**
 * PrivateNotepad v3 — zero-knowledge notepad backend.
 *
 * The server is dumb, blinded storage (trust model unchanged from v1/v2):
 *   - it never sees plaintext, keys, or note titles / directory names in the clear
 *   - every id is a random 16-hex string generated CLIENT-side; the server only
 *     validates its shape and NEVER accepts client-chosen path names (that is
 *     the path-traversal defence)
 *   - note blobs, directory-metadata blobs and the display-cache index are
 *     opaque base64 ciphertext: iv(12 bytes) || AES-256-GCM ciphertext+tag
 *
 * Storage layout (sharded like PrivateBin to limit files per directory):
 *   data/admin.uid                registered administrator's uid (metadata only)
 *   data/audit.log                append-only admin action log  (metadata only)
 *   data/purge.epoch              global purge counter, +1 on every admin purge
 *   data/server.id                data-dir generation token, new one per (re)creation
 *   data/<xx>/<uid>/index         encrypted display cache (titles, folder names)
 *   data/<xx>/<uid>/<nid>         one encrypted note blob (top level)
 *   data/<xx>/<uid>/<did>/meta    encrypted folder metadata {name, created}
 *   data/<xx>/<uid>/<did>/<nid>   encrypted note blob inside folder <did>
 *
 * The server's file listing is the structural truth; the index blob is only an
 * optional client-side cache so the file tree can render without decrypting
 * every note. If the cache is lost or desyncs, the client rebuilds it from the
 * listing — nothing becomes unrecoverable.
 *
 * v3 additions over v2:
 *   - one level of user folders (physical subdirs; deeper nesting later = more
 *     recursion here, no data migration)
 *   - moving notes between top level and folders (server-side rename of
 *     ciphertext — the server never sees content)
 *   - explicit administrator registration: the admin slot is CLAIMED on purpose
 *     by a visitor while it is free, never inherited by accident; purge needs
 *     typed confirmation client-side and is written to an audit log
 *   - per-user storage quota
 *
 * Honest caveats (inherent to zero-knowledge + no accounts):
 *   - possession of the localStorage key is the only proof of identity; the
 *     server cannot cryptographically verify it, so the admin allowlist is an
 *     honour system. Anyone who learns the admin uid could call purge. The
 *     audit log exists to make abuse visible.
 *   - XSS is the killer: any injected script can read localStorage. Keep the
 *     strict CSP in index.html.
 *   - metadata visible to the server: pseudonymous uid, blob sizes/timestamps.
 */

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');
header("Content-Security-Policy: default-src 'none'");

const DATA_DIR        = __DIR__ . '/data';
const ADMIN_FILE      = DATA_DIR . '/admin.uid';
const AUDIT_LOG       = DATA_DIR . '/audit.log';
const PURGE_EPOCH_FILE = DATA_DIR . '/purge.epoch';
const SERVER_ID_FILE   = DATA_DIR . '/server.id';
const MAX_NOTE_BYTES  = 2 * 1024 * 1024;    // base64 ciphertext per note
const MAX_INDEX_BYTES = 512 * 1024;         // encrypted display cache
const MAX_META_BYTES  = 4 * 1024;           // encrypted folder metadata
const QUOTA_BYTES     = 50 * 1024 * 1024;   // total ciphertext per user
const ID_RE           = '/\A[a-f0-9]{16}\z/'; // 8 random bytes, hex

/* ---------- plumbing ---------- */

function respond(array $payload, int $code = 200): void
{
    http_response_code($code);
    echo json_encode($payload);
    exit;
}

function fail(string $msg, int $code = 400): void
{
    respond(['ok' => false, 'error' => $msg], $code);
}

function inputJson(): array
{
    $raw = file_get_contents('php://input');
    if (strlen($raw) > MAX_NOTE_BYTES) {
        fail('Request body too large.');
    }
    $data = json_decode($raw, true);
    if (!is_array($data)) {
        fail('Invalid JSON body.');
    }
    return $data;
}

function validId(?string $id): bool
{
    return is_string($id) && preg_match(ID_RE, $id) === 1;
}

/* Payload sanity: must be valid base64 (we cannot check more — zero knowledge). */
function validCipher(?string $data): bool
{
    return is_string($data) && strlen($data) > 0
        && base64_decode($data, true) !== false;
}

function userDir(string $uid): string
{
    return DATA_DIR . '/' . substr($uid, 0, 2) . '/' . $uid;
}

function notePath(string $uid, string $dirId, string $nid): string
{
    $root = userDir($uid);
    return $dirId === '' ? $root . '/' . $nid : $root . '/' . $dirId . '/' . $nid;
}

function ensureDir(string $dir): void
{
    if (is_dir($dir)) return;
    if (!@mkdir($dir, 0770, true) && !is_dir($dir)) {
        $err = error_get_last();
        error_log('PrivateNotepad: cannot create ' . $dir . ' — '
            . ($err['message'] ?? 'unknown error')
            . ' (the web-server user needs write access to the app directory; see README Troubleshooting)');
        fail('Storage error: the server cannot create its data directory — the web-server user lacks write permission. See the README (Troubleshooting).', 500);
    }
}

/* Atomic write: temp file + rename, so a crash never leaves a half note. */
function atomicPut(string $file, string $data): void
{
    $tmp = $file . '.tmp.' . bin2hex(random_bytes(4));
    if (@file_put_contents($tmp, $data, LOCK_EX) === false) {
        @unlink($tmp);
        $err = error_get_last();
        error_log('PrivateNotepad: write failed for ' . $tmp . ' — ' . ($err['message'] ?? 'unknown error'));
        fail('Storage error: the server could not write the note file. See the server error log.', 500);
    }
    if (!rename($tmp, $file)) {
        @unlink($tmp);
        error_log('PrivateNotepad: rename failed ' . $tmp . ' -> ' . $file);
        fail('Storage error: the server could not commit the note file. See the server error log.', 500);
    }
}

function usedBytes(string $uid): int
{
    $root = userDir($uid);
    if (!is_dir($root)) return 0;
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS)
    );
    $sum = 0;
    foreach ($it as $f) {
        if ($f->isFile()) $sum += $f->getSize();
    }
    return $sum;
}

function countFiles(string $dir): int
{
    if (!is_dir($dir)) return 0;
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS)
    );
    $n = 0;
    foreach ($it as $f) {
        if ($f->isFile()) $n++;
    }
    return $n;
}

function rmRecursive(string $dir): int
{
    if (!is_dir($dir)) return 0;
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    $n = 0;
    foreach ($it as $f) {
        if ($f->isDir()) @rmdir($f->getPathname());
        else { @unlink($f->getPathname()); $n++; }
    }
    @rmdir($dir);
    return $n;
}

function audit(string $line): void
{
    @file_put_contents(AUDIT_LOG, gmdate('c') . ' ' . $line . "\n", FILE_APPEND | LOCK_EX);
}

/* Global purge counter: advances by one on every real (non-preview) admin
   purge and is reported with every tree response. A browser that stored a
   LOWER value on its last visit knows the server was purged since then —
   that is how a returning user's client wipes its stale identity and starts
   fresh (see detectPurgeReset() in app.js). The counter is metadata only. */
function purgeEpoch(): int
{
    if (!is_file(PURGE_EPOCH_FILE)) return 0;
    return (int)trim((string)file_get_contents(PURGE_EPOCH_FILE));
}

/* Data-directory generation token: a random value created once, when the data
   directory is first initialised, and shipped with every tree response. If the
   whole data directory is deleted by hand (a manual test reset, a reinstall,
   a restore), purge.epoch dies with it — but the recreated directory gets a
   NEW token, so browsers that remember the previous one know their server-side
   data vanished and start from scratch (see detectPurgeReset() in app.js).
   fopen 'x' never clobbers a token created by a concurrent request. */
function serverId(): string
{
    $id = @file_get_contents(SERVER_ID_FILE);
    if (is_string($id) && trim($id) !== '') return trim($id);
    $fh = @fopen(SERVER_ID_FILE, 'x');
    if ($fh !== false) { fwrite($fh, bin2hex(random_bytes(16)) . "\n"); fclose($fh); }
    $id = @file_get_contents(SERVER_ID_FILE);
    return is_string($id) ? trim($id) : '';
}

/* ---------- handlers ---------- */

/**
 * GET action=tree — the structural truth: which note blobs exist at top level
 * and inside which (one-level) folders. One level only, by design; folder
 * names themselves live encrypted inside each folder's meta blob.
 */
function handleTree(string $uid): void
{
    $root = userDir($uid);
    $tree = ['notes' => [], 'dirs' => []];
    if (is_dir($root)) {
        foreach (scandir($root, SCANDIR_SORT_NONE) ?: [] as $e) {
            if ($e === '.' || $e === '..') continue;
            $p = $root . '/' . $e;
            if (preg_match(ID_RE, $e) !== 1) continue;      // skips index, meta, tmp files
            if (is_file($p)) {
                $tree['notes'][] = $e;
            } elseif (is_dir($p)) {
                $inner = ['id' => $e, 'notes' => []];
                foreach (scandir($p, SCANDIR_SORT_NONE) ?: [] as $f) {
                    $fp = $p . '/' . $f;
                    if (preg_match(ID_RE, $f) === 1 && is_file($fp)) $inner['notes'][] = $f;
                }
                sort($inner['notes']);
                $tree['dirs'][] = $inner;
            }
        }
    }
    sort($tree['notes']);
    usort($tree['dirs'], static fn(array $a, array $b) => strcmp($a['id'], $b['id']));
    respond(['ok' => true, 'tree' => $tree, 'used' => usedBytes($uid), 'quota' => QUOTA_BYTES,
             'purgeEpoch' => purgeEpoch(), 'serverId' => serverId()]);
}

function handleIndex(string $uid): void
{
    $file = userDir($uid) . '/index';
    $method = $_SERVER['REQUEST_METHOD'];

    if ($method === 'GET') {
        if (!is_file($file)) {
            respond(['ok' => true, 'data' => null]);
        }
        respond(['ok' => true, 'data' => file_get_contents($file)]);
    }
    if ($method === 'POST') {
        $body = inputJson();
        $data = $body['data'] ?? null;
        if (!validCipher($data) || strlen($data) > MAX_INDEX_BYTES) {
            fail('Invalid or oversized index.');
        }
        ensureDir(dirname($file));
        atomicPut($file, $data);
        respond(['ok' => true]);
    }
    fail('Method not allowed.', 405);
}

function handleNote(string $uid): void
{
    $method = $_SERVER['REQUEST_METHOD'];
    $nid = $_GET['id'] ?? '';
    $dir = $_GET['dir'] ?? '';
    if (!validId($nid)) fail('Invalid note id.');
    if ($dir !== '' && !validId($dir)) fail('Invalid directory id.');
    $file = notePath($uid, $dir, $nid);

    if ($method === 'GET') {
        if (!is_file($file)) {
            fail('Note not found.', 404);
        }
        respond(['ok' => true, 'data' => file_get_contents($file)]);
    }
    if ($method === 'POST') {
        if ($dir !== '' && !is_dir(dirname($file))) {
            fail('Directory does not exist.', 404);
        }
        $body = inputJson();
        $data = $body['data'] ?? null;
        if (!validCipher($data) || strlen($data) > MAX_NOTE_BYTES) {
            fail('Invalid or oversized note.');
        }
        if (usedBytes($uid) + strlen($data) > QUOTA_BYTES) {
            fail('Storage quota exceeded (' . (QUOTA_BYTES >> 20) . ' MB per user).');
        }
        ensureDir(dirname($file));
        atomicPut($file, $data);
        respond(['ok' => true, 'used' => usedBytes($uid)]);
    }
    if ($method === 'DELETE') {
        if (is_file($file)) {
            unlink($file);
        }
        respond(['ok' => true]);
    }
    fail('Method not allowed.', 405);
}

/**
 * Folder metadata. POST is an UPSERT: it creates the folder if needed and
 * writes/overwrites its encrypted metadata blob — that is how folder renames
 * and notebook-backup restores work. Ids are client-generated, so an "exists"
 * collision is essentially impossible and overwriting metadata is harmless.
 * GET reads; DELETE removes the folder WITH everything inside (the client
 * confirms with the user first).
 */
function handleDir(string $uid): void
{
    $did = $_GET['id'] ?? '';
    if (!validId($did)) fail('Invalid directory id.');
    $dir  = userDir($uid) . '/' . $did;
    $meta = $dir . '/meta';
    $method = $_SERVER['REQUEST_METHOD'];

    if ($method === 'GET') {
        if (!is_file($meta)) fail('Directory not found.', 404);
        respond(['ok' => true, 'data' => file_get_contents($meta)]);
    }
    if ($method === 'POST') {
        $body = inputJson();
        $data = $body['data'] ?? null;
        if (!validCipher($data) || strlen($data) > MAX_META_BYTES) {
            fail('Invalid or oversized directory metadata.');
        }
        ensureDir($dir);
        atomicPut($meta, $data);
        respond(['ok' => true]);
    }
    if ($method === 'DELETE') {
        if (!is_dir($dir)) fail('Directory not found.', 404);
        respond(['ok' => true, 'files' => rmRecursive($dir)]);
    }
    fail('Method not allowed.', 405);
}

/**
 * Move a note blob between top level and folders (or vice versa). Pure
 * server-side rename of ciphertext; ids were validated by the client, shape-
 * validated here. Destination must exist and must be free.
 */
function handleMove(string $uid): void
{
    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') fail('Method not allowed.', 405);
    $nid  = $_GET['id'] ?? '';
    $from = $_GET['from'] ?? '';
    $to   = $_GET['to'] ?? '';
    if (!validId($nid)) fail('Invalid note id.');
    if ($from !== '' && !validId($from)) fail('Invalid source directory.');
    if ($to   !== '' && !validId($to))   fail('Invalid target directory.');
    if ($from === $to) fail('Source and target are the same.');

    $src = notePath($uid, $from, $nid);
    $dst = notePath($uid, $to, $nid);
    if (!is_file($src)) fail('Note not found.', 404);
    if ($to !== '' && !is_dir(dirname($dst))) fail('Target directory does not exist.', 404);
    if (file_exists($dst)) fail('A note with that id already exists at the target.', 409);
    if (!rename($src, $dst)) fail('Storage error.', 500);
    respond(['ok' => true]);
}

/**
 * Administrator: an explicit, claim-once slot.
 *   GET                    -> {adminRegistered, isAdmin}
 *   POST &register         -> claim the slot (only while it is free)
 *   POST &purge=preview    -> count what a purge would delete (no changes)
 *   POST &purge            -> delete every user's data except the admin's
 * The admin uid is metadata, not content: the server still cannot read anyone's
 * notes. Because there are no accounts, the server cannot verify the caller
 * truly owns the admin key — see the caveats in the file header.
 */
function handleAdmin(string $uid): void
{
    $method = $_SERVER['REQUEST_METHOD'];

    if ($method === 'GET') {
        $registered = is_file(ADMIN_FILE);
        $adminUid = $registered ? trim((string)file_get_contents(ADMIN_FILE)) : null;
        respond([
            'ok' => true,
            'adminRegistered' => $registered,
            'isAdmin' => $registered && $adminUid !== null && hash_equals($adminUid, $uid),
        ]);
    }
    if ($method !== 'POST') fail('Method not allowed.', 405);

    if (isset($_GET['register'])) {
        if (is_file(ADMIN_FILE)) {
            fail('An administrator is already registered.', 409);
        }
        ensureDir(DATA_DIR);
        if (file_put_contents(ADMIN_FILE, $uid, LOCK_EX) === false) {
            fail('Storage error.', 500);
        }
        audit('REGISTER ' . $uid);
        respond(['ok' => true]);
    }
    if (isset($_GET['purge'])) {
        if (!is_file(ADMIN_FILE)) fail('No administrator is registered.', 409);
        $adminUid = trim((string)file_get_contents(ADMIN_FILE));
        if (!hash_equals($adminUid, $uid)) fail('Not the registered administrator.', 403);

        $preview = ($_GET['purge'] === 'preview');
        $users = 0;
        $files = 0;
        foreach (scandir(DATA_DIR, SCANDIR_SORT_NONE) ?: [] as $shard) {
            /* Only real shards (two hex chars) are ever considered, so '.' ,
               '..' , .htaccess, admin.uid and audit.log can never be touched. */
            if (preg_match('/\A[a-f0-9]{2}\z/', $shard) !== 1) continue;
            $shardPath = DATA_DIR . '/' . $shard;
            if (!is_dir($shardPath)) continue;
            foreach (scandir($shardPath, SCANDIR_SORT_NONE) ?: [] as $otherUid) {
                if (!validId($otherUid)) continue;           // same defence one level down
                $otherPath = $shardPath . '/' . $otherUid;
                if (!is_dir($otherPath) || $otherUid === $adminUid) continue;
                $n = countFiles($otherPath);
                if (!$preview) rmRecursive($otherPath);
                $users++;
                $files += $n;
            }
            if (!$preview) {
                $left = array_diff(scandir($shardPath, SCANDIR_SORT_NONE) ?: [], ['.', '..']);
                if ($left === []) @rmdir($shardPath);        // tidy empty shards
            }
        }
        if (!$preview) {
            $epoch = purgeEpoch() + 1;
            atomicPut(PURGE_EPOCH_FILE, (string)$epoch);
            audit('PURGE admin=' . $adminUid . ' users=' . $users . ' files=' . $files . ' epoch=' . $epoch);
        }
        respond(['ok' => true, 'preview' => $preview, 'users' => $users, 'files' => $files,
                 'purgeEpoch' => purgeEpoch()]);
    }
    fail('Unknown admin operation.', 400);
}

/* ---------- bootstrap + routing ---------- */

if (!is_dir(DATA_DIR)) {
    /* Recreate the data root if missing. If this fails (permissions), we do
       NOT fail here — the first write hits ensureDir(), which reports a
       specific, actionable storage error instead of a silent 500. */
    if (@mkdir(DATA_DIR, 0770, true) || is_dir(DATA_DIR)) {
        if (!file_exists(DATA_DIR . '/.htaccess')) {
            if (@file_put_contents(DATA_DIR . '/.htaccess', "Require all denied\n") === false) {
                error_log('PrivateNotepad: could not write data/.htaccess (direct-access guard) — check data/ permissions.');
            }
        }
    }
}

$action = $_GET['action'] ?? '';
$uid = $_GET['uid'] ?? '';
if (!validId($uid)) {
    fail('Invalid user id.');
}

switch ($action) {
    case 'tree':
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') fail('Method not allowed.', 405);
        handleTree($uid);
        break;
    case 'index':
        handleIndex($uid);
        break;
    case 'note':
        handleNote($uid);
        break;
    case 'dir':
        handleDir($uid);
        break;
    case 'move':
        handleMove($uid);
        break;
    case 'admin':
        handleAdmin($uid);
        break;
    default:
        fail('Unknown action.', 404);
}
