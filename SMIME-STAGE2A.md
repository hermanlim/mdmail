# S/MIME decryption — Stage 2a

Adds decryption of CMS `EnvelopedData` (RFC 5652) "encrypted at rest" messages
(Stalwart stores the whole message as an `application/pkcs7-mime;
smime-type=enveloped-data` part, usually `smime.p7m`) to the mdmail reader.

## What changed

### `src/smime.rs` (new)
A library module porting the proven crypto from the standalone spike
(`/home/admin/.hermes/cache/scratch/smime-spike/src/main.rs`) verbatim:

- `decrypt(p7m, cert, key) -> Result<Vec<u8>, String>` — decrypts a pkcs7-mime
  blob (raw DER, base64, PEM-armoured base64, or a full MIME message) into the
  inner MIME bytes. Supports AES-128-CBC / AES-256-CBC content encryption, RSA
  key transport (PKCS#1 v1.5 `rsaEncryption` and RSAES-OAEP with SHA-1/256/384/512),
  and recipient matching by `issuerAndSerialNumber` (default) or
  `subjectKeyIdentifier`. Clear `String` errors that never contain key material.
- `certificate(pem_or_der)` / `private_key(pem_or_der)` — load a cert (DER or
  PEM) and an RSA key (PKCS#8 / PKCS#1, PEM or DER).
- `read_pkcs7(&[u8])` — normalise DER / base64 / PEM / MIME input to DER.
- Key/cert store: `Key { cert, key }`, `load() -> Option<&'static Key>` cached
  for the process lifetime. Env override `MDMAIL_SMIME_CERT` + `MDMAIL_SMIME_KEY`
  (paths to PEM files); otherwise `config_dir()/smime/{cert,key}.pem`. No UI yet.
  Key material is never logged (errors name only the failure mode, not the bytes).
- Reader wiring: `is_encrypted(m)` (walks `attachments` + `bodyStructure` for an
  `application/pkcs7-mime` / `smime.p7m` part), `expand_message(c, &mut m)`
  (downloads the raw blob, decrypts, re-parses with `mail-parser`, and rebuilds
  `textBody` / `htmlBody` / `bodyValues` plus a display-only `_smimeAttachments`
  list). Any failure leaves `m` untouched — the reader keeps the old "no text,
  smime.p7m attachment" display.
- Unit tests (fixed non-secret fixtures committed under `tests/fixtures/smime/`):
  14 tests covering every decrypt combination, wrong-recipient failure, non-pkcs7
  rejection, inner-MIME re-parse, and detection.

### `Cargo.toml`
Added the spike's crates at identical versions: `cms 0.2`, `der 0.7`, `spki 0.7`,
`rsa 0.9`, `x509-cert 0.2`, `aes 0.8`, `cbc 0.1`, `cipher 0.4`, `sha1 0.10`, and
`sha2-0-10` (aliased `sha2 0.10`; mdmail already depends on `sha2 0.11`).
`aes`/`cbc`/`cipher`/`sha1`/`sha2 0.10` were already in the tree via keyring's
Secret Service, so no new heavyweight deps.

### `src/msgload.rs`
One line in `fetch_in`: `crate::smime::expand_message(c, &mut m);` after the
existing `tnef::expand_message`, so the body is decrypted once on the fetch
worker before `prepare_message_body` runs and the result is cached.

### `src/tnef.rs`
`shown_attachments` now falls back to `smime::SHOWN_FIELD` (`_smimeAttachments`)
after `_tnefAttachments`, so the reader lists the decrypted inner attachments
(display-only) without touching any of the ~11 call sites.

### `src/main.rs`
`mod smime;`.

### `tests/fixtures/smime/` (new, committed)
`generate.sh` (openssl 3.x, reproducible) plus the generated, non-secret test
fixtures: `cert.pem` / `key.pem` (PKCS#8) / `key_pkcs1.pem` / `other_cert.pem` /
`other_key.pem`, and the p7m blobs `m_128_iss.p7m` (AES-128, issuerAndSerialNumber,
DER), `m_256_iss.p7m`, `m_128_kid.p7m` (subjectKeyIdentifier), `a_256_iss.p7m`
(binary attachment), `m_128_iss.pem` (PEM), `m_128_iss.smime` (full MIME), plus the
plaintext `multipart.eml` / `attach.eml` round-trip targets.

## Build / test results

- `cargo check --no-default-features` — **passes** (GTK/webkit2gtk are not
  installed in this VM; the crate type-checks without the default `linux-web`
  feature). 3 pre-existing warnings in other files, none in `smime.rs`.
- `cargo check --no-default-features --tests` — **passes** (the `smime` test
  module and the new wiring type-check).
- `CARGO_PROFILE_TEST_DEBUG=0 cargo test --no-default-features smime -j 1` —
  **passes: 14/14 tests ok, 0 failed** (4507 other tests filtered out). See the
  link note below for why `CARGO_PROFILE_TEST_DEBUG=0` is required on this VM.
- Crypto correctness is confirmed by the same tests (byte-for-byte against the
  committed openssl fixtures), and independently by the spike's `test.sh`:
  **8/8 passed** — AES-128/256-CBC, issuerAndSerialNumber + `-keyid`, binary
  attachment, PKCS#1 key, and DER / PEM / full-MIME input encodings.

## Notes on the test link (OOM)

The mdmail test harness links the whole app (100+ modules' `#[cfg(test)]` code)
into one binary. On this 8 GB aarch64 VM, GNU `ld --gc-sections` over a full
`debuginfo` test binary exceeds available memory (baseline services already hold
~4 GB resident; systemd-oomd kills the linker once swap fills). The fix that
works here is to strip debuginfo from the test target only:

```
CARGO_PROFILE_TEST_DEBUG=0 cargo test --no-default-features smime -j 1
```

This shrinks the mdmail object files and the link (deps keep their dev
debuginfo), and the whole thing builds + runs in ~4 minutes. A plain
`cargo test smime` (debuginfo=1) does not finish linking on this VM.

## Left for Stage 2b

- Settings import UI (`src/ui/settings_page/`) to pick the cert + private key.
- Store the private key in the OS keyring (`keyring`, via the existing
  `src/platform` / `src/secrets.rs` wiring) instead of a plaintext file, and
  re-load on change (drop the `OnceLock` cache or key it on the keyring item).
- Real download/save of decrypted inner attachments (they are display-only now:
  no JMAP blob ids; needs a `smime` fetch path analogous to `tnef::Batch`, using
  the `smime.parent` / `smime.index` marker already on each entry).
- Inline-image `cid:` resolution for decrypted HTML bodies.
- `fetch_plain` (the text-only reader path) still shows the raw body for an
  encrypted message; route it through `expand_message` too if desired.
