# Encrypted Files — feature project plan

Status: milestone 2 done; milestone 3 (local switch + identity check), most of milestone 4
(encrypt uploads, decrypt previews/downloads/zips, attachments attach plaintext) and the
sharing backend (`rewrap_add`) implemented; sharing UI, lock badges, recovery export and
folder keys not started
Owner: Dada / Sora, mdmail fork
Scope: mdmail's Files view and Stalwart JMAP file storage (FileNode + blobs)

## 1. What this is

Files uploaded through mdmail's **Files** view are stored in Stalwart's blob store in
plaintext today. Stalwart's public-key "encryption at rest" only covers mailbox messages,
and its server-side blob encryption still lets the server read everything. This project
makes mdmail encrypt files **on this computer before upload**, and decrypt them **on this
computer after download**, so the server, its disks, backups and hosting provider only ever
hold ciphertext.

The encryption key can be shared with other people when needed: each file's key is wrapped
to the recipients the owner chooses (using the same S/MIME certificates and OpenPGP keys
mdmail already knows), and shared folders can have a group key that is rotated when someone
leaves.

This is an mdmail-side feature. It requires no Stalwart changes and works with any server
that offers JMAP file storage (`urn:ietf:params:jmap:filenode` + blobs).

## 2. Goals and non-goals

Goals:

- A file uploaded from mdmail is unreadable to anyone without an authorised private key,
  including the mail server administrator and anyone with a copy of the server's disk or
  backups.
- Other users can be given access to a file or a folder without sharing a password.
- Removing a user from a folder is possible; future files are no longer readable by them.
- Works transparently for normal use: upload from mdmail, see a listing, preview where
  possible, download/open locally. No extra step for single-recipient (just me) files once
  the feature is enabled and unlocked.
- No plaintext or unwrapped file key is written to disk, logs, crash reports or sync data
  by accident.
- Keeps the existing safety rule: local decryption is explicit and fail-safe; an
  unreadable/undecryptable file is shown as locked with a clear reason, never as plaintext
  or silently corrupted.

Non-goals (first version):

- Hiding file metadata from the server (file names, folder names, sizes, modification
  times, upload times). The server still sees these unless a later phase encrypts names too.
- Protecting against malicious code running as the user on an unlocked computer, or against a
  compromised server that serves modified ciphertext (AEAD detects tampering, but the
  server can refuse service or roll back to an older ciphertext).
- Server-side search/indexing/previews of encrypted files. Search over names remains local;
  content search is not offered.
- Encrypting existing plaintext files automatically without asking: existing files need a
  deliberate migration that re-uploads ciphertext and removes the old blob (see §9).
- Recovery of a lost key: there is no backdoor; recovery options are a user-held recovery
  key/passphrase or sharing with another of the user's own devices (see §5).

## 3. Threat model

Protected against:

- Server administrator/root reading file contents.
- Theft or leak of the server's RocksDB/blob store, backups, or storage backend.
- Network observers (TLS already covers transport; ciphertext covers storage).
- A recipient who is later removed from a shared folder reading files added after rotation
  (files they already downloaded cannot be revoked).

Not protected against:

- Someone with the unlocked mdmail app/keychain while it is running.
- The recipient of a file leaking it (normal for any shared data).
- The server lying about whether a file exists or serving an older version.
- Traffic analysis of file count, sizes and timing (mitigated only if padding is added
  later; not in v1).

## 4. Cryptography

Use audited primitives already present or already in the build graph where possible
(`aes-gcm`, `x25519-dalek`, `hkdf`, `rand`, `zeroize`, `argon2`, RSA from `rsa`/`cms` for
existing S/MIME support). Prefer AES-256-GCM on macOS/ARM (hardware accelerated); a
ChaCha20-Poly1305 implementation may be added as an alternative cipher id for portability.
All randomness from the OS CSPRNG. All keys zeroized when dropped.

### 4.1 Keys

- **Content key (CK)** — random 256-bit key generated per file. Encrypts one file's bytes.
  Never stored unwrapped on the server.
- **File identity key (IK)** — the user's long-lived private key for decrypting their own
  files. The existing S/MIME private key (or OpenPGP secret key) is the default identity,
  so the recipient's public key is the same one already in the user's address book.
  A dedicated X25519 file identity key can be added later as an alternative for users
  without S/MIME/PGP.
- **Recipient wrap** — `wrap = public-key-encrypt(recipient_key, CK)`.
  - For an S/MIME RSA certificate: RSA-OAEP-SHA-256 (MGF1-SHA-256).
  - For an OpenPGP key: OpenPGP public-key encryption of the CK (or a small envelope
    containing it), using mdmail's existing PGP support; prefer an X25519 subkey when one
    exists, otherwise RSA.
  - For a shared folder: CK is wrapped by a **folder key (FK)** instead, and FK is wrapped
    to every member. This avoids wrapping CK separately to every member for every file.
- **Folder key (FK)** — random 256-bit key per encrypted folder, stored wrapped to each
  member (including the owner). Rotate FK when the member list changes (see §7).
- **Local unlock** — IK/FK material lives in the OS keystore (`src/secrets.rs`) under the
  existing profile entries, or as passphrase-protected bundles (Argon2id + AES-256-GCM) for
  portable recovery/export. Never plaintext on disk. Keychain access uses the existing
  mdmail identity; on macOS the login keychain may prompt once per app launch.

### 4.2 File format (v1, "MDME1")

One FileNode per encrypted file; its blob is the complete self-contained container:

```
magic       "MDME1\0\0\0"             8 bytes
version     1                         1 byte
alg         cipher id (AES-256-GCM)   1 byte
flags       bitmask                   2 bytes
pre_len     u32 LE
pre         plaintext JSON (wraps)    pre_len bytes
header_len  u32 LE
header      encrypted header (AEAD)   header_len bytes
payload     chunk sequence
```

The clear preamble carries only what is needed to find a key and parse the container; the
file's own metadata is encrypted in the header:

```json
{
  "v": 1,
  "alg": "AES-256-GCM",
  "chunkSize": 1048576,
  "headerNonce": "<base64 12 bytes>",
  "chunkNonce": "<base64 12 bytes>",
  "folderKeyId": null,
  "wraps": [
    {"type": "smime", "id": "helios@hlim.email", "alg": "RSA-OAEP-256", "key": "<base64 wrapped CK>"}
  ]
}
```

The encrypted header (AEAD under CK, AAD = the preamble) holds `{"name", "mime", "size",
"created"}`. Wraps must be readable before the header can be decrypted (the recipient finds
their wrap, unwraps CK, then opens the header), so the wrap list stays in the clear
preamble; recipient ids therefore count as visible metadata in v1.

- Header is encrypted with CK (or FK for folder-key files) using a nonce derived from a
  random 96-bit header nonce stored beside it; AAD is the plaintext preamble
  (`magic|version|alg|flags`) so version/cipher downgrade is detected.
- Each payload chunk is `chunk_len u32 | nonce 12 bytes | AES-256-GCM ciphertext + tag`.
  A unique nonce per chunk is derived from a per-file random 96-bit base plus the chunk
  index (never reused with the same key). The chunk index and file id are in the AAD so
  chunks cannot be reordered or truncated undetected. Final chunk carries an end marker
  with total length; truncation before the marker fails closed.
- `chunkSize` 1 MiB default (bounded 64 KiB..16 MiB by header parser). Streaming enc/dec so
  large files never sit whole in memory; encryption/decryption can run off the UI thread.
- Original bytes are stored exactly (no newline/MIME transcoding). The container is a
  binary opaque file; the server sees only the container size and name (the server-visible
  FileNode name is the original name unless metadata-hiding is enabled later; the true
  name inside the header is authoritative for mdmail).
- Empty files are valid (header only). A file larger than server limits fails before
  upload with a clear error.
- Unknown algorithm/version/flags fail closed with a distinct message ("This file needs a
  newer mdmail" / "Unsupported encryption").

### 4.3 What is authenticated

AEAD on header and chunks detects modification. The header's `wraps` list is authenticated
with the header; removing/adding a recipient requires re-encrypting the header with CK (and
therefore requires CK, i.e. an authorised user). No separate signature is needed in v1;
optional sender signature can be added later using the existing S/MIME/PGP signing code.

## 5. Key management and sharing

- Enabling encrypted files creates/uses the user's file identity:
  - default: the S/MIME certificate/key already imported in mdmail (or the login
    Keychain S/MIME identity), else an OpenPGP key, else generate a dedicated X25519
    identity key stored in the OS keystore (exportable as a passphrase-protected backup).
- Per-file default: wraps only the owner's key (`just me`).
- **Share a file** with a recipient: pick a contact/recipient from existing recipient keys
  (S/MIME cert or PGP public key), unwrap CK with the owner's IK, add a new wrap for the
  recipient, re-encrypt the header, replace the FileNode blob (server-side `FileNode/set`
  update). Recipients without a known public key cannot be added; the dialog explains how
  to import one in Settings › Password & sign-in › Recipient keys.
- **Encrypted folder** (shared key): create folder with an FK; every file in it carries
  `folderKeyId` and its header is encrypted with FK (CK still per-file for crypto hygiene,
  wrapped by FK; or simplify v1: file header/payload encrypted directly under FK-derived
  per-file keys via HKDF(FK, fileId|nonce), so sharing a folder does not need per-file
  header rewrites when a member is added/removed). `FK` is wrapped to each member; adding
  a member adds a wrap; removing a member rotates FK (new FK) and future uploads use it.
  Files written under an old FK stay readable to removed members who kept the old wrap;
  the rotate dialog offers to re-encrypt existing files for a clean cut (slow, opt-in).
- **Other devices of the owner**: exporting a recovery/transfer bundle (passphrase-
  protected, Argon2id) and importing it on the second device; or adding the second
  device's public key as a recipient (if it has an S/MIME/PGP identity). No plaintext key
  sync via Stalwart settings sync.
- **Lost key**: files are unrecoverable; UI makes this explicit before enabling and before
  exporting a recovery bundle. A printed/offline recovery key is the recommended backup.

## 6. Where it plugs into mdmail

Existing code areas (for the implementation tasks):

- `src/files.rs` — listing model, accounts, node type helpers, cache.
- `src/files_x.rs` — upload/download, zip plan, replace, naming rules.
- `src/ui/window/files_view.rs` — Files view state, uploads, previews, actions.
- `src/ui/files_page.rs` — Files page drawing, dialogs, selection.
- `src/local_file.rs` / `src/attachments.rs` — local preview/open/save paths; must only
  receive decrypted bytes through a scoped temporary file (or in-memory handle) and clean
  up afterwards.
- `src/jmap.rs` — blob upload/download; no protocol changes, encrypted bytes are uploaded
  as an opaque `application/octet-stream` blob and FileNode created/replaced as today.
- `src/smime.rs`, `src/pgp.rs`, `src/secrets.rs` — recipient wrap/unwrap and key storage.
- `src/security.rs` / Settings pages — enable/disable, identity choice, recovery export/
  import, shared-folder membership.
- New module `src/encrypted_files.rs` (model + container format + streaming cipher) and
  `src/ui/window/encrypted_files.rs` (dialogs and unlock state), with pure functions kept
  separate from drawing for tests.

Format detection: mdmail recognises a FileNode blob as encrypted by its magic after
download (and by a filename suffix such as `.mdme` to avoid downloading every file just to
check; suffix is a convenience, never trusted for parsing). Legacy/plain files remain
readable and are labelled "Not encrypted".

## 7. UX outline

- Settings › Password & sign-in (or a new Encrypted Files section):
  - "Encrypt files uploaded from mdmail" toggle (off by default) with a short threat-model
    note and explicit "lost key = lost files" warning.
  - Identity/key status (which S/MIME/PGP/X25519 key is used), recovery export/import.
  - Shared folders list and members; remove member triggers FK rotation prompt.
- Files view:
  - Lock badge on encrypted files; a "locked" placeholder when no key is available.
  - Upload from the Files view encrypts on device before `Blob/upload` (progress shows
    "Encrypting…" then "Uploading…"); downloads decrypt on device before preview/save.
  - New file (text) created encrypted when the target folder is encrypted or the global
    toggle is on.
  - File menu: Share…, Manage access…, Remove encryption… (owner only, with confirmation),
    Export recovery key.
  - Unlock prompt: Touch ID/Keychain first; passphrase/recovery key fallback for exported
    keys; cancellation leaves files locked, never blocks the rest of mdmail.
- Preview: images/PDF/text can be decrypted to an in-memory buffer/temp file for the
  existing preview path; no server-side thumbnail/preview is requested for encrypted files.
- Search: names remain searchable in the local listing; no content search of encrypted
  blobs on the server. Zip download decrypts each file locally before packing (and can
  include only files whose keys are available; missing keys reported clearly).

## 8. Errors and edge cases

- Wrong/absent key, tampered header/chunk, truncated file, unsupported version/algorithm:
  each has a distinct locked/error state; never fall back to "plaintext as-is".
- Partial upload/failure: the old FileNode/blob remains until the new encrypted blob is
  committed; no plaintext temporary file is left behind (wipe buffers; use temp file with
  0600 and delete on drop).
- Replacement/conflict handling (`files_x.rs` replace flow) re-encrypts before the
  FileNode/set; server-side copies of ciphertext preserve the container.
- Zip download of mixed/legacy files keeps legacy files as-is (warn "contains unencrypted
  files" if relevant).
- File size growth: header/wraps/nonces add a few hundred bytes plus 16-byte tag per
  chunk; quota check uses ciphertext size and fails early before upload.
- Multi-account: keys are per account/profile; unified view shows the owning account's lock
  state; never try a key from another account.
- Demo mode: in-memory keys and no real upload; tests can use fixed test vectors.

## 9. Existing files / migration

- Existing files stay plaintext and labelled "Not encrypted". The UI offers an optional
  "Encrypt existing files…" action in a folder (owner only): download each, encrypt,
  upload as a new blob, update the FileNode, delete the old blob, verify before deleting
  the plaintext copy. Requires confirmation and enough quota for temporary double storage.
- Automatic background migration is not part of v1.
- Turning the feature off stops encrypting new uploads; existing encrypted files remain
  encrypted and decryptable (the toggle never deletes keys).

## 10. Milestones (suggested order)

1. **Spec + threat model sign-off** — this document; agree defaults (cipher, metadata
   visibility, identity source). (0.5–1 day)
2. **Container + crypto core** (`src/encrypted_files.rs`) — preamble/header/chunk format,
   streaming enc/dec, AAD, truncation/tamper detection, key wrap/unwrap adapters for
   existing S/MIME + PGP keys and an X25519 fallback, zeroize; property/unit tests and fixed
   test vectors committed in-repo. (2–4 days)
3. **Local key store + identity** — enable toggle, identity selection, OS keystore entries,
   passphrase recovery bundle (Argon2id + AES-256-GCM). (1–2 days)
4. **Files integration** — upload encrypt/preview decrypt/download decrypt/replace/zip;
   opaque container over existing JMAP blob calls; locked states and errors. (3–5 days)
5. **UI** — Settings section, lock badges, unlock prompt, Share/Manage access/Remove
   encryption, migration prompt. (2–4 days)
6. **Shared folders + sharing** — folder key wraps, add/remove member, key rotation,
   re-wrap; share dialog using recipient keys. (3–5 days)
7. **Hardening + live test** — tamper/fuzz/round-trip across chunk sizes and large files,
   Stalwart live upload/download/replace/zip test, no plaintext-in-logs check, performance
   on nanoT, user trial. (2–3 days)

## 11. Test plan

- Known-answer vectors: fixed keys/nonces/CK -> exact bytes for header and chunks.
- Round-trip: 0 bytes, tiny, exact chunk boundary, chunk boundary ±1, multi-chunk, large
  (>= 128 MiB) streaming, random mime/name unicode.
- Tamper: flip every preamble/header/chunk byte region; wrong key; wrong chunk order;
  duplicated/dropped chunk; truncated before final marker; unknown alg/version.
- Share: owner decrypt; recipient decrypt; non-recipient fails; add recipient; remove
  recipient before/after rotation; multi-device recovery import.
- Integration: upload/preview/download/save/zip/replace/delete against Stalwart on
  m.hlim.email; server receives only ciphertext (inspect uploaded blob bytes); logs and
  temp files contain no plaintext or raw keys; Keychain entries cleaned on forget.
- Regression: all existing Files tests plus the full suite on nanoT (macOS) green.

## 12. Open questions for Dada

- Cipher default: AES-256-GCM only in v1 (fast on Apple silicon) vs also
  ChaCha20-Poly1305 for interop. Recommendation: AES-256-GCM only in v1, add second cipher
  only if portability requires it.
- Metadata: accept that file/folder names, sizes and times stay visible to the server in
  v1? (Recommended yes; optional phase 2 can encrypt names with a folder manifest.)
- Identity: reuse S/MIME/PGP keys as recipients (recommended; fits existing Settings >
  Recipient keys) or introduce a dedicated file identity key per account? Recommended:
  reuse when present, offer generated X25519 identity for accounts without one.
- Shared folders: v1 includes per-file share first, folder keys second? (Recommended:
  ship single-owner + per-file share first, then folder keys.)
- Any need for Windows/Linux client interop later? (This fork is macOS-only; the container
  format should still be documented for future clients.)
