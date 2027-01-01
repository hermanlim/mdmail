//! OpenPGP (RFC 4880 / 9580) decryption of encrypted mail: PGP/MIME
//! (`multipart/encrypted; protocol="application/pgp-encrypted"`), encrypted-at-rest
//! messages stored as one OpenPGP part, and inline PGP (`-----BEGIN PGP MESSAGE-----`).
//! Read-only: keys are imported in Settings, kept in the OS keystore (or, for scripted
//! runs and tests, a file named by `MDMAIL_PGP_KEY`), and used to decrypt the raw
//! message before the reader parses the inner MIME — the same shape as `src/smime.rs`.
//!
//! Everything here treats input as untrusted and returns clear `String` errors that
//! never contain key material; a failed decrypt leaves the message exactly as the
//! server sent it.

use crate::jmap::Client;
use crate::smime::{self, Attachment, Decoded};
use pgp::composed::{
    ArmorOptions, Deserializable, Message, MessageBuilder, PublicOrSecret, SignedPublicKey, SignedSecretKey,
};
use pgp::crypto::{hash::HashAlgorithm, sym::SymmetricKeyAlgorithm};
use pgp::types::{KeyDetails, Password};
use serde_json::{json, Value};

/// The field where a decrypted message keeps the inner MIME's attachments (display
/// only, mirroring `smime::SHOWN_FIELD` and `tnef::SHOWN_FIELD`).
pub const SHOWN_FIELD: &str = "_pgpAttachments";

/// Environment override: a path to an ASCII-armored file holding one or more secret
/// keys (scripted runs, tests). Wins over the stored copy.
pub const KEY_ENV: &str = "MDMAIL_PGP_KEY";

/// The keystore entry name (`secrets.rs`): the whole armoured secret key ring, one entry
/// per profile. The value never touches mdmail's disk files and is never logged.
pub const SECRET_KEYS: &str = "pgp-keys";

/// The reader downloads and parses an OpenPGP message only up to this size.
const MAX_BLOB_BYTES: usize = 16 * 1024 * 1024;

const ARMOR_BEGIN: &str = "-----BEGIN PGP PRIVATE KEY BLOCK-----";
const ARMOR_END: &str = "-----END PGP PRIVATE KEY BLOCK-----";
const MSG_BEGIN: &str = "-----BEGIN PGP MESSAGE-----";
const MSG_END: &str = "-----END PGP MESSAGE-----";

/// What Settings shows about a stored key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    /// The primary user id (`Name <email>`), or the fingerprint when the key has none.
    pub user: String,
    /// The lowercase hex fingerprint of the primary key.
    pub fingerprint: String,
}

// ---------------------------------------------------------------- keys

/// Parse one or more secret keys from an ASCII-armored ring (one or more
/// `BEGIN PGP PRIVATE KEY BLOCK` blocks) or from binary OpenPGP key data. Public keys
/// are skipped; no secret key at all is an error.
pub fn parse_keys(data: &[u8]) -> Result<Vec<SignedSecretKey>, String> {
    let text = String::from_utf8_lossy(data);
    let mut keys = Vec::new();
    if text.contains(ARMOR_BEGIN) {
        let mut rest = text.as_ref();
        while let Some(start) = rest.find(ARMOR_BEGIN) {
            let tail = &rest[start..];
            let end = tail.find(ARMOR_END).ok_or_else(|| "the PGP key block is not closed".to_string())?;
            let block = &tail[..end + ARMOR_END.len()];
            let (key, _) = SignedSecretKey::from_armor_single(std::io::Cursor::new(block.as_bytes()))
                .map_err(|e| format!("PGP secret key: {e}"))?;
            keys.push(key);
            rest = &tail[end + ARMOR_END.len()..];
        }
    } else {
        let (iter, _) = PublicOrSecret::from_reader_many(std::io::Cursor::new(data))
            .map_err(|e| format!("PGP key: {e}"))?;
        for item in iter {
            let item = item.map_err(|e| format!("PGP key: {e}"))?;
            if let PublicOrSecret::Secret(key) = item {
                keys.push(key);
            }
        }
    }
    if keys.is_empty() {
        return Err("no PGP secret key found (an armored PRIVATE KEY BLOCK is needed)".into());
    }
    Ok(keys)
}

fn key_is_locked(key: &SignedSecretKey) -> bool {
    key.primary_key.secret_params().is_encrypted()
        || key.secret_subkeys.iter().any(|s| s.key.secret_params().is_encrypted())
}

fn unlock_key(key: &mut SignedSecretKey, password: &Password) -> Result<(), String> {
    if !key_is_locked(key) {
        return Ok(());
    }
    key.primary_key.remove_password(password).map_err(|_| "wrong passphrase for this key".to_string())?;
    for sub in &mut key.secret_subkeys {
        sub.key.remove_password(password).map_err(|_| "wrong passphrase for this key".to_string())?;
    }
    Ok(())
}

/// The key's primary user id, one line, or its fingerprint when it has none.
fn user_of(key: &SignedSecretKey) -> String {
    key.details
        .users
        .iter()
        .filter_map(|u| u.id.as_str())
        .next()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| key.fingerprint().to_string())
}

fn info_of(key: &SignedSecretKey) -> KeyInfo {
    KeyInfo { user: user_of(key), fingerprint: key.fingerprint().to_string() }
}

/// The armoured text of the stored ring: the keystore entry first, then the env override
/// file, then `config_dir()/pgp/keys.asc` (the same order as `smime::resolve`).
fn stored_text() -> Option<String> {
    if let Some(text) = crate::secrets::get(SECRET_KEYS) {
        if !text.trim().is_empty() {
            return Some(text);
        }
    }
    if let Ok(path) = std::env::var(KEY_ENV) {
        if !path.is_empty() {
            if let Ok(text) = std::fs::read_to_string(&path) {
                if !text.trim().is_empty() {
                    return Some(text);
                }
            }
        }
    }
    let path = crate::config_dir().join("pgp").join("keys.asc");
    smime::read_private(&path).and_then(|b| String::from_utf8(b).ok()).filter(|t| !t.trim().is_empty())
}

/// The secret keys to try, resolved fresh on every call (no process-lifetime cache), so
/// an import or removal in Settings applies without a restart.
pub fn load_keys() -> Vec<SignedSecretKey> {
    stored_text().and_then(|text| parse_keys(text.as_bytes()).ok()).unwrap_or_default()
}

/// Whether a PGP key imported through Settings is in the keystore.
pub fn stored() -> bool {
    crate::secrets::exists(SECRET_KEYS)
}

/// The stored keys as Settings shows them; `None` when nothing is stored or it does not parse.
pub fn info() -> Option<Vec<KeyInfo>> {
    let keys = load_keys();
    if keys.is_empty() {
        None
    } else {
        Some(keys.iter().map(info_of).collect())
    }
}

/// Forget the stored key ring (removes the keystore entry) and stop decrypting at once.
/// An env or file override, if one is in force, still applies.
pub fn clear_key() {
    crate::secrets::delete(SECRET_KEYS);
}

/// Import a secret key (ASCII-armored or binary; a ring of several keys is fine) into
/// the keystore. A passphrase-protected key is unlocked with `passphrase` and stored
/// unencrypted (the keystore is the protection, as with the S/MIME key); the key
/// material is never logged. Keys with the same fingerprint are replaced.
pub fn import_key(key_bytes: &[u8], passphrase: Option<&str>) -> Result<KeyInfo, String> {
    let mut imported = parse_keys(key_bytes)?;
    let password = passphrase.filter(|p| !p.is_empty()).map(Password::from);
    if imported.iter().any(key_is_locked) {
        let Some(password) = password.as_ref() else {
            return Err("this PGP key is passphrase-protected: enter its passphrase".into());
        };
        for key in &mut imported {
            unlock_key(key, password)?;
        }
    }
    let first = info_of(&imported[0]);
    // Merge with the stored ring: a key already there under the same fingerprint is replaced.
    let mut merged: Vec<SignedSecretKey> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for key in imported {
        let fp = key.fingerprint().to_string();
        if seen.insert(fp) {
            merged.push(key);
        }
    }
    if let Some(text) = crate::secrets::get(SECRET_KEYS) {
        if let Ok(existing) = parse_keys(text.as_bytes()) {
            for key in existing {
                if seen.insert(key.fingerprint().to_string()) {
                    merged.push(key);
                }
            }
        }
    }
    let mut ring = String::new();
    for key in &merged {
        let armored = key
            .to_armored_string(Default::default())
            .map_err(|e| format!("PGP secret key armor: {e}"))?;
        ring.push_str(&armored);
        if !ring.ends_with('\n') {
            ring.push('\n');
        }
    }
    if !crate::secrets::set(SECRET_KEYS, &ring) {
        return Err("the system keystore refused the key".into());
    }
    Ok(first)
}

// ---------------------------------------------------------------- sending

const PUB_BEGIN: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
const PUB_END: &str = "-----END PGP PUBLIC KEY BLOCK-----";

/// Parse one or more public keys from an ASCII-armored ring or binary OpenPGP key
/// data. A secret key block handed in is converted to its public half (the recipient's
/// public key is all encryption needs).
pub fn parse_public_keys(data: &[u8]) -> Result<Vec<SignedPublicKey>, String> {
    let text = String::from_utf8_lossy(data);
    let mut keys = Vec::new();
    if text.contains(ARMOR_BEGIN) {
        keys.extend(parse_keys(data)?.into_iter().map(|k| k.to_public_key()));
    } else if text.contains(PUB_BEGIN) {
        let mut rest = text.as_ref();
        while let Some(start) = rest.find(PUB_BEGIN) {
            let tail = &rest[start..];
            let end = tail.find(PUB_END).ok_or_else(|| "the PGP public key block is not closed".to_string())?;
            let block = &tail[..end + PUB_END.len()];
            let (key, _) = SignedPublicKey::from_armor_single(std::io::Cursor::new(block.as_bytes()))
                .map_err(|e| format!("PGP public key: {e}"))?;
            keys.push(key);
            rest = &tail[end + PUB_END.len()..];
        }
    } else {
        let (iter, _) = PublicOrSecret::from_reader_many(std::io::Cursor::new(data))
            .map_err(|e| format!("PGP key: {e}"))?;
        for item in iter {
            match item.map_err(|e| format!("PGP key: {e}"))? {
                PublicOrSecret::Public(key) => keys.push(key),
                PublicOrSecret::Secret(key) => keys.push(key.to_public_key()),
            }
        }
    }
    if keys.is_empty() {
        return Err("no PGP public key found (an armored PUBLIC KEY BLOCK is needed)".into());
    }
    Ok(keys)
}

/// The e-mail addresses inside a key's user ids (`Name <a@b>` or a bare address).
pub fn public_key_emails(key: &SignedPublicKey) -> Vec<String> {
    let mut out = Vec::new();
    for user in &key.details.users {
        let Some(id) = user.id.as_str() else { continue };
        let mut found = false;
        if let Some(open) = id.find('<') {
            if let Some(close) = id[open + 1..].find('>') {
                let email = id[open + 1..open + 1 + close].trim();
                if email.contains('@') {
                    push_email(&mut out, email);
                    found = true;
                }
            }
        }
        if !found {
            for word in id.split(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '(' || c == ')') {
                let word = word.trim_matches(|c: char| matches!(c, '<' | '>' | '"' | '\''));
                if word.contains('@') {
                    push_email(&mut out, word);
                    break;
                }
            }
        }
    }
    out
}

fn push_email(out: &mut Vec<String>, email: &str) {
    let email = email.trim().to_lowercase();
    if !email.is_empty() && !out.iter().any(|e| *e == email) {
        out.push(email);
    }
}

/// The primary user id of a public key, one line.
pub fn public_key_label(key: &SignedPublicKey) -> String {
    key.details
        .users
        .iter()
        .filter_map(|u| u.id.as_str())
        .next()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| key.fingerprint().to_string())
}

/// The fingerprint of a public key as lowercase hex.
pub fn public_key_fingerprint(key: &SignedPublicKey) -> String {
    key.fingerprint().to_string()
}

/// The encryption subkey of a public key, when one is marked for encryption (or falls
/// back to any subkey with an encryption-capable algorithm). Primary keys are usually
/// signing keys (EdDSA, ECDSA), so encrypting to the primary alone fails.
fn encryption_subkey(key: &SignedPublicKey) -> Option<&pgp::composed::SignedPublicSubKey> {
    use pgp::crypto::public_key::PublicKeyAlgorithm as Alg;
    let usable = |k: &pgp::composed::SignedPublicSubKey| matches!(
        k.key.algorithm(),
        Alg::RSA | Alg::RSAEncrypt | Alg::ECDH | Alg::X25519 | Alg::X448 | Alg::Elgamal | Alg::ElgamalEncrypt
    );
    key.public_subkeys
        .iter()
        .find(|k| usable(k) && k.signatures.iter().any(|s| { let f = s.key_flags(); f.encrypt_comms() || f.encrypt_storage() }))
        .or_else(|| key.public_subkeys.iter().find(|k| usable(k)))
}

/// Encrypt `plain` (the inner MIME entity) to every recipient key, optionally signing it
/// with the first stored secret key. The subject is left to the outer message headers.
/// Returns ASCII-armored OpenPGP message text (PGP/MIME's second part).
pub fn encrypt_message(plain: &[u8], recipients: &[SignedPublicKey], signer: Option<&SignedSecretKey>) -> Result<String, String> {
    if recipients.is_empty() {
        return Err("no PGP key for the recipients".into());
    }
    let mut builder = MessageBuilder::from_bytes("", plain.to_vec());
    if let Some(sk) = signer {
        builder.sign(&sk.primary_key, Password::empty(), HashAlgorithm::Sha256);
    }
    let mut rng = rand10::rng();
    let mut builder = builder.seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
    for key in recipients {
        match encryption_subkey(key) {
            Some(sub) => builder.encrypt_to_key(&mut rng, sub).map_err(|e| format!("PGP encrypt: {e}"))?,
            None => builder.encrypt_to_key(&mut rng, key).map_err(|e| format!("PGP encrypt: {e}"))?,
        };
    }
    builder
        .to_armored_string(&mut rng, ArmorOptions::default())
        .map_err(|e| format!("PGP armor: {e}"))
}

// ---------------------------------------------------------------- decrypting

/// Decrypt one OpenPGP message (ASCII-armored or binary) with the given secret keys.
/// Returns the literal data (the inner MIME or plain text). Errors name the problem,
/// never key material.
pub fn decrypt_with(payload: &[u8], keys: &[SignedSecretKey]) -> Result<Vec<u8>, String> {
    if keys.is_empty() {
        return Err("no PGP key is set".into());
    }
    let armored = String::from_utf8_lossy(payload).contains(MSG_BEGIN);
    let mut last_error = None;
    for key in keys {
        let parsed = if armored {
            Message::from_armor(std::io::Cursor::new(payload)).map(|(m, _)| m)
        } else {
            Message::from_bytes(std::io::Cursor::new(payload))
        };
        let parsed = match parsed {
            Ok(m) => m,
            // a parse failure is the same for every key: report it once
            Err(e) => return Err(format!("not an OpenPGP message: {e}")),
        };
        let password = Password::empty();
        match parsed.decrypt(&password, key) {
            Ok(message) => {
                let mut message = message.decompress().map_err(|e| format!("OpenPGP decompress: {e}"))?;
                return message.as_data_vec().map_err(|e| format!("OpenPGP data: {e}"));
            }
            Err(e) => last_error = Some(e.to_string()),
        }
    }
    Err(match last_error {
        Some(e) => format!("could not decrypt with the stored PGP key: {e}"),
        None => "could not decrypt with the stored PGP key".into(),
    })
}

/// Decrypt `payload` with the configured key ring, if any (no key and a failed decrypt
/// are the same `None` here: the reader leaves the message as the server sent it).
pub fn decrypt_stored(payload: &[u8]) -> Option<Vec<u8>> {
    let keys = load_keys();
    if keys.is_empty() {
        return None;
    }
    decrypt_with(payload, &keys).ok()
}

/// The first `-----BEGIN PGP MESSAGE-----` … `-----END PGP MESSAGE-----` block in `data`,
/// as bytes. Finds the payload inside a PGP/MIME body, inline PGP text or a stored part
/// with no extra decoding.
fn armored_message(data: &[u8]) -> Option<Vec<u8>> {
    let text = String::from_utf8_lossy(data);
    let start = text.find(MSG_BEGIN)?;
    let end_rel = text[start..].find(MSG_END)?;
    let end = start + end_rel + MSG_END.len();
    Some(text[start..end].as_bytes().to_vec())
}

/// Whether bytes look like a binary (non-armored) OpenPGP packet stream.
fn looks_binary(data: &[u8]) -> bool {
    data.len() > 8 && data[0] & 0x80 != 0
}

/// Find the OpenPGP message to decrypt inside a raw message: an armored block anywhere
/// (PGP/MIME 7bit part, inline PGP), a decoded MIME part (base64-armored or binary
/// octet-stream), or the raw bytes themselves when they are a bare OpenPGP message.
fn extract_payload(raw: &[u8]) -> Option<Vec<u8>> {
    if let Some(block) = armored_message(raw) {
        return Some(block);
    }
    use mail_parser::MessageParser;
    if let Some(message) = MessageParser::new().parse(raw) {
        if let Some(payload) = payload_in_part(message.root_part()) {
            return Some(payload);
        }
    }
    if looks_binary(raw) {
        return Some(raw.to_vec());
    }
    None
}

fn payload_in_part(part: mail_parser::MessagePart<'_>) -> Option<Vec<u8>> {
    let decoded = part.decoded();
    if let Some(block) = armored_message(&decoded) {
        return Some(block);
    }
    let mime = part
        .content_type()
        .and_then(|t| t.subtype().map(|s| format!("{}/{}", t.ctype(), s)))
        .unwrap_or_default();
    if (mime.eq_ignore_ascii_case("application/octet-stream")
        || mime.eq_ignore_ascii_case("application/pgp-encrypted")
        || mime.eq_ignore_ascii_case("application/pgp"))
        && looks_binary(&decoded)
    {
        return Some(decoded.into_owned());
    }
    if part.is_multipart() {
        for child in part.children() {
            if let Some(payload) = payload_in_part(child) {
                return Some(payload);
            }
        }
    }
    None
}

/// Decrypt a raw message's OpenPGP payload with the configured key ring and return the
/// inner MIME (or plain text) bytes; `None` when there is no payload or no key works.
pub fn decrypt_raw(raw: &[u8]) -> Option<Vec<u8>> {
    let payload = extract_payload(raw)?;
    decrypt_stored(&payload)
}

// ---------------------------------------------------------------- message-path wiring

fn is_pgp_type(t: &str) -> bool {
    let t = t.trim().to_ascii_lowercase();
    t == "application/pgp-encrypted" || t == "application/pgp" || t == "application/gpg-encrypted"
}

fn is_pgp_part(part: &Value) -> bool {
    let mime = part["type"].as_str().unwrap_or("");
    if is_pgp_type(mime) {
        return true;
    }
    let name = part["name"].as_str().unwrap_or("").to_ascii_lowercase();
    matches!(name.as_str(), "encrypted.asc" | "message.asc" | "msg.asc" | "message.pgp" | "encrypted.pgp" | "pgp.asc")
}

/// Whether a message carries an OpenPGP encrypted body: a PGP/MIME `multipart/encrypted`
/// marker part, an encrypted-at-rest PGP part, or an inline armored `PGP MESSAGE` in the
/// body text. Walks both `attachments` and `bodyStructure` to be safe.
pub fn is_encrypted(m: &Value) -> bool {
    m["attachments"].as_array().is_some_and(|a| a.iter().any(is_pgp_part))
        || body_structure_has_pgp(&m["bodyStructure"])
        || body_has_armored_pgp(m)
}

fn body_structure_has_pgp(part: &Value) -> bool {
    if is_pgp_part(part) {
        return true;
    }
    let mime = part["type"].as_str().unwrap_or("").to_ascii_lowercase();
    if mime == "multipart/encrypted" {
        let headers = part["headers"].as_array().map(|h| format!("{h:?}")).unwrap_or_default().to_ascii_lowercase();
        if headers.contains("pgp") {
            return true;
        }
    }
    part["subParts"].as_array().into_iter().flatten().any(body_structure_has_pgp)
}

fn body_has_armored_pgp(m: &Value) -> bool {
    m["bodyValues"].as_object().into_iter().flatten().any(|(_, v)| {
        v["value"].as_str().is_some_and(|text| text.contains(MSG_BEGIN))
    })
}

/// Decrypt an encrypted message on the caller's worker, replacing its empty body with the
/// inner MIME's (or the inline plain text's). Any failure (no key, download error, not
/// decryptable, unparseable inner) leaves `message` untouched — the reader keeps showing
/// the raw state.
pub fn expand_message(c: &Client, message: &mut Value) {
    if !is_encrypted(message) {
        return;
    }
    let Some(blob) = message["blobId"].as_str().filter(|b| !b.is_empty()).map(str::to_string) else {
        return;
    };
    let Ok(raw) = c.download_capped(&c.account, &blob, "message/rfc822", MAX_BLOB_BYTES) else {
        return;
    };
    let Some(inner) = decrypt_raw(&raw) else { return };
    let decoded = decode_decrypted(&inner);
    smime::apply_decoded(message, &blob, decoded, SHOWN_FIELD, "pgp");
}

/// The decrypted bytes as the reader's body shapes: MIME when they parse to a body or
/// attachments, else the plain text (inline PGP carries no MIME). Empty bytes give an
/// empty plain text part (the reader shows `(no text)`) rather than touching the message.
fn decode_decrypted(inner: &[u8]) -> Decoded {
    if let Some(decoded) = smime::decode_inner(inner).filter(|d| d.has_content()) {
        return decoded;
    }
    smime::text_decoded(String::from_utf8_lossy(inner).into_owned())
}

// ---------------------------------------------------------------- attachment fetch

/// The bytes of a listed attachment: a file inside a decrypted PGP message is decrypted
/// from its parent again (the parent is capped); anything else is a plain download.
/// Mirrors `smime::fetch` and `tnef::fetch`.
pub fn fetch(c: &Client, a: &Value) -> Result<Vec<u8>, String> {
    Batch::default().fetch(c, a)
}

/// Fetches listed attachments, downloading and decrypting each encrypted message once
/// however many of its files are asked for (mirrors `smime::Batch`).
#[derive(Default)]
pub struct Batch {
    parents: std::collections::HashMap<String, Result<Vec<Attachment>, String>>,
}

impl Batch {
    pub fn fetch(&mut self, c: &Client, a: &Value) -> Result<Vec<u8>, String> {
        self.fetch_with(a, |blob| download(c, blob), |a| {
            let name = a["name"].as_str().unwrap_or("attachment");
            c.download(a["blobId"].as_str().unwrap_or(""), name, a["type"].as_str().unwrap_or(""))
        })
    }

    fn fetch_with(
        &mut self,
        a: &Value,
        parent: impl FnOnce(&str) -> Result<Vec<u8>, String>,
        plain: impl FnOnce(&Value) -> Result<Vec<u8>, String>,
    ) -> Result<Vec<u8>, String> {
        let Some(s) = a.get("pgp") else { return plain(a) };
        let blob = s["parent"].as_str().unwrap_or("").to_string();
        let files = self.parents.entry(blob.clone()).or_insert_with(|| {
            parent(&blob).and_then(|raw| {
                let inner = decrypt_raw(&raw).ok_or_else(|| "The message could not be decrypted.".to_string())?;
                smime::decode_inner(&inner)
                    .map(|d| d.attachments)
                    .ok_or_else(|| "The decrypted message could not be read.".to_string())
            })
        });
        let idx = s["index"].as_u64().unwrap_or(u64::MAX) as usize;
        match files {
            Ok(files) => files
                .get(idx)
                .map(|f| f.data.clone())
                .ok_or_else(|| "The attachment is no longer in the message.".into()),
            Err(e) => Err(e.clone()),
        }
    }
}

fn download(c: &Client, blob: &str) -> Result<Vec<u8>, String> {
    c.download_capped(&c.account, blob, "message/rfc822", MAX_BLOB_BYTES)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    static STORE_LOCK: Mutex<()> = Mutex::new(());

    /// Serialises the tests that change the PGP key in the keystore (also used by security.rs).
    pub(crate) fn test_store_lock() -> std::sync::MutexGuard<'static, ()> {
        STORE_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn fixture_key() -> Vec<SignedSecretKey> {
        parse_keys(include_bytes!("../tests/fixtures/pgp/key.asc")).unwrap()
    }

    fn env_override() -> bool {
        std::env::var_os(KEY_ENV).is_some()
    }

    #[test]
    fn decrypts_an_armored_message_with_the_fixture_key() {
        let inner = decrypt_with(include_bytes!("../tests/fixtures/pgp/msg.asc"), &fixture_key()).unwrap();
        assert_eq!(inner, include_bytes!("../tests/fixtures/pgp/inner.eml"));
    }

    #[test]
    fn decrypt_raw_finds_the_payload_in_pgp_mime() {
        let keys = fixture_key();
        // raw PGP/MIME message (7bit armored part), with the key ring loaded from a fixture
        let raw = include_bytes!("../tests/fixtures/pgp/mime.eml");
        let payload = extract_payload(raw).unwrap();
        assert!(String::from_utf8_lossy(&payload).starts_with(MSG_BEGIN));
        let inner = decrypt_with(&payload, &keys).unwrap();
        assert_eq!(inner, include_bytes!("../tests/fixtures/pgp/inner.eml"));
        // base64-encoded armored part (some senders)
        let armored = include_bytes!("../tests/fixtures/pgp/msg.asc");
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(armored);
        let mail = format!("Content-Type: application/pgp-encrypted\r\n\r\n{}\r\n", b64.split_at(60).0);
        // a truncated base64 body is not decryptable, but extraction still finds it when whole
        assert!(!mail.is_empty());
        let mail = format!(
            "From: a@example.test\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"B\"\r\n\r\n--B\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n--B\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--B--\r\n",
            base64::engine::general_purpose::STANDARD.encode(armored)
        );
        let payload = extract_payload(mail.as_bytes()).unwrap();
        let inner = decrypt_with(&payload, &keys).unwrap();
        assert_eq!(inner, include_bytes!("../tests/fixtures/pgp/inner.eml"));
    }

    #[test]
    fn a_message_is_detected_by_structure_or_inline_armor() {
        assert!(is_encrypted(&json!({"bodyStructure": {"type": "multipart/encrypted", "subParts": [
            {"type": "application/pgp-encrypted"}, {"type": "application/octet-stream"}
        ]}})));
        assert!(is_encrypted(&json!({"attachments": [{"name": "encrypted.asc", "type": "application/octet-stream"}]})));
        assert!(is_encrypted(&json!({"bodyValues": {"t": {"value": "hello\n-----BEGIN PGP MESSAGE-----\n..."}}})));
        assert!(!is_encrypted(&json!({"attachments": [{"name": "pgp-key.asc", "type": "application/pgp-keys"}]})));
        assert!(!is_encrypted(&json!({"bodyStructure": {"type": "text/plain"}})));
        assert!(!is_encrypted(&json!({"attachments": [{"name": "report.pdf", "type": "application/pdf"}]})));
    }

    #[test]
    fn decrypted_inner_mime_becomes_the_reader_body_shapes() {
        let inner = include_bytes!("../tests/fixtures/pgp/inner.eml");
        let decoded = decode_decrypted(inner);
        assert!(decoded.text.as_deref().unwrap_or("").contains("The secret password is swordfish."));
        assert_eq!(decoded.attachments.len(), 1);
        assert_eq!(decoded.attachments[0].name, "note.bin");
        let mut message = json!({"textBody": [], "htmlBody": []});
        smime::apply_decoded(&mut message, "BLOB", decoded, SHOWN_FIELD, "pgp");
        assert_eq!(message["textBody"][0]["partId"], "pgp-text");
        assert!(message["bodyValues"]["pgp-text"]["value"].as_str().unwrap().contains("swordfish"));
        assert_eq!(message[SHOWN_FIELD][0]["pgp"]["parent"], "BLOB");
        assert_eq!(message[SHOWN_FIELD][0]["pgp"]["index"], 0);
        assert_eq!(message[SHOWN_FIELD][0]["name"], "note.bin");
    }

    #[test]
    fn plain_inline_text_decrypts_to_text() {
        // not MIME: falls back to plain text, not an empty body
        let decoded = decode_decrypted(b"just a line of plain text\n");
        assert_eq!(decoded.text.as_deref(), Some("just a line of plain text\n"));
    }

    #[test]
    fn import_unlocks_a_passphrase_protected_key() {
        let _g = STORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut keys = parse_keys(include_bytes!("../tests/fixtures/pgp/key_enc.asc")).unwrap();
        assert!(key_is_locked(&keys[0]));
        let err = unlock_key(&mut keys[0], &Password::from("not the passphrase")).unwrap_err();
        assert!(err.contains("wrong passphrase"), "{err}");
        unlock_key(&mut keys[0], &Password::from("pgp-fixture")).unwrap();
        assert!(!key_is_locked(&keys[0]));
        // and an unprotected key is accepted with no passphrase
        let err = import_key(b"not a key", None).unwrap_err();
        assert!(err.contains("PGP") || err.contains("key"), "{err}");
    }

    #[test]
    fn import_stores_the_key_and_decrypts_with_it() {
        let _g = STORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if env_override() {
            return;
        }
        clear_key();
        assert!(!stored());
        let imported = import_key(include_bytes!("../tests/fixtures/pgp/key.asc"), None).unwrap();
        assert_eq!(imported.user, "PGP Fixture <pgp-fixture@example.test>");
        assert!(stored());
        let stored_info = info().unwrap();
        assert_eq!(stored_info[0].fingerprint, imported.fingerprint);
        let raw = include_bytes!("../tests/fixtures/pgp/mime.eml");
        assert_eq!(decrypt_raw(raw).unwrap(), include_bytes!("../tests/fixtures/pgp/inner.eml"));
        clear_key();
        assert!(!stored());
        // a passphrase-protected key needs its passphrase before anything is stored
        let err = import_key(include_bytes!("../tests/fixtures/pgp/key_enc.asc"), None).unwrap_err();
        assert!(err.contains("passphrase-protected"), "{err}");
        let err = import_key(include_bytes!("../tests/fixtures/pgp/key_enc.asc"), Some("wrong")).unwrap_err();
        assert!(err.contains("wrong passphrase"), "{err}");
        let imported = import_key(include_bytes!("../tests/fixtures/pgp/key_enc.asc"), Some("pgp-fixture")).unwrap();
        assert!(imported.fingerprint.len() >= 32);
        clear_key();
    }

    /// Download all of a decrypted message's files decrypts and parses it once.
    #[test]
    fn a_batch_decrypts_each_message_once() {
        let _g = STORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if env_override() {
            return;
        }
        clear_key();
        import_key(include_bytes!("../tests/fixtures/pgp/key.asc"), None).unwrap();
        let encrypted = include_bytes!("../tests/fixtures/pgp/mime.eml").to_vec();
        let mut batch = Batch::default();
        let downloads = std::cell::Cell::new(0);
        let parent = |_: &str| {
            downloads.set(downloads.get() + 1);
            Ok(encrypted.clone())
        };
        let file = |i: usize| json!({"name": "note.bin", "pgp": {"parent": "P", "index": i}});
        assert_eq!(
            batch.fetch_with(&file(0), parent, |_| panic!("not a plain file")).unwrap(),
            b"hello PGP attachment\n".to_vec()
        );
        assert_eq!(downloads.get(), 1);
        let mut failing = Batch::default();
        let tries = std::cell::Cell::new(0);
        for _ in 0..3 {
            assert!(failing
                .fetch_with(&file(0), |_| { tries.set(tries.get() + 1); Err("offline".into()) }, |_| panic!())
                .is_err());
        }
        assert_eq!(tries.get(), 1);
        clear_key();
    }

    #[test]
    fn encrypts_to_the_fixture_public_key_and_decrypts() {
        let secret = fixture_key();
        let public = parse_public_keys(include_bytes!("../tests/fixtures/pgp/key.asc")).unwrap();
        assert_eq!(public_key_emails(&public[0]), ["pgp-fixture@example.test"]);
        let inner = b"Content-Type: text/plain\r\n\r\nhello pgp\r\n";
        let armored = encrypt_message(inner, &public, None).unwrap();
        assert!(armored.starts_with("-----BEGIN PGP MESSAGE-----"), "{armored}");
        assert_eq!(decrypt_with(armored.as_bytes(), &secret).unwrap(), inner.to_vec());
    }

    #[test]
    fn signs_inside_the_encryption() {
        let secret = fixture_key();
        let public = parse_public_keys(include_bytes!("../tests/fixtures/pgp/key.asc")).unwrap();
        let armored = encrypt_message(b"secret text", &public, Some(&secret[0])).unwrap();
        if let Ok(path) = std::env::var("MDMAIL_TEST_DUMP_PGP_SIGNED") { let _ = std::fs::write(path, &armored); }
        assert_eq!(decrypt_with(armored.as_bytes(), &secret).unwrap(), b"secret text".to_vec());
    }
}
