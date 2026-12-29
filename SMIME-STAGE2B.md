# S/MIME key storage + Settings UI — Stage 2b-1

Adds keystore-backed storage for the S/MIME certificate + private key and a Settings
UI to import, inspect and remove it. No plaintext key on disk: the pair lives in the
existing secrets layer (macOS Keychain / Windows Credential Manager / Linux Secret
Service) under dedicated entry names.

## What changed

### `src/smime.rs`
- Key storage in the existing keyring layer (`crate::secrets`) under entry names
  `smime-cert` / `smime-key` (per profile, PEM text, never logged).
- `load()` now resolves fresh on every call — the process-lifetime `OnceLock` cache
  is gone, so an import or removal applies to the next message without a restart.
- Resolution order: keystore first, then `MDMAIL_SMIME_CERT`/`MDMAIL_SMIME_KEY`
  (paths to PEM files), then `config_dir()/smime/{cert,key}.pem`.
- `import_pem(cert, key) -> Result<CertInfo, _>` validates and stores an unencrypted
  certificate (PEM/DER) + private key (PKCS#8 or PKCS#1 PEM/DER); the key is checked
  against the certificate's public key (mismatch is rejected up front, not silently
  on every message). Passphrase-encrypted PKCS#8 keys are rejected (unencrypted only;
  no PKCS#12 — no `pkcs12` crate).
- `clear_key()`, `stored()`, `info() -> Option<CertInfo>` (subject `CN <email>`,
  `notAfter` as `YYYY-MM-DD`, `expired`), `decrypt_stored()`.
- `expand_message` uses `decrypt_stored`; the decrypted reader path is unchanged.

### `src/settings.rs`
- Privacy & security gains an **S/MIME** section: a status row (certificate subject +
  expiry, or "No key installed"), **Import S/MIME key…** and (when installed)
  **Remove key**.

### `src/ui/window/settings_view.rs`
- `smime.import`: picks the cert + key files, classifies each by parsing, checks and
  stores the pair, reports success/errors inline (never shows key material).
- `smime.remove`: clears the keystore entries.

### `src/ui/settings_page/registry.rs`
- Section icon for "S/MIME" (key icon).

## Build / test results

- `cargo check --no-default-features --tests` — **passes** (3 pre-existing warnings
  elsewhere; none in the touched files).
- `CARGO_PROFILE_TEST_DEBUG=0 cargo test --no-default-features -j 1 smime` —
  **18/18 pass** (14 Stage 2a crypto tests + 4 store tests: import→decrypt round
  trip, mismatched-key rejection, encrypted-key rejection, PKCS#1/DER import).
- `... cargo test --no-default-features -j 1 settings_wiring` — **32/32 pass**
  (row-read / button-action / one-page-per-key / page-count invariants).
- `... cargo test --no-default-features -j 1 registry` — **5/5 pass**.

## Left for Stage 2b-2

- Real download/save of decrypted inner attachments (still display-only; needs a
  `smime` fetch path analogous to `tnef::Batch`).
- Inline-image `cid:` resolution for decrypted HTML bodies.
- `fetch_plain` (text-only reader path) still shows the raw body for an encrypted
  message; route it through `expand_message` too.
