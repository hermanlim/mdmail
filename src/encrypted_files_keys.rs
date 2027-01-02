//! Key wrapping for encrypted Files: turn the 32-byte content key of a `MDME1` container
//! into a recipient `Wrap` using the S/MIME/PGP keys mdmail already imports, and unwrap it
//! with the user's own stored keys. The container itself is in `encrypted_files.rs`.
use crate::encrypted_files::Wrap;
use crate::pgp as pgp_api;
use ::pgp::composed::{SignedPublicKey, SignedSecretKey};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};

pub const KIND_SMIME: &str = "smime";
pub const KIND_PGP: &str = "pgp";

fn unwrap_ck(bytes: Vec<u8>) -> Result<[u8; 32], String> {
    let got: [u8; 32] = bytes.try_into().map_err(|_| "The wrapped file key has the wrong size.".to_string())?;
    Ok(got)
}

/// Wrap `ck` to an S/MIME certificate (CMS EnvelopedData, as the outgoing encrypted mail
/// already uses). `id` is the certificate's first e-mail address, else its hex fingerprint.
pub fn wrap_smime(ck: &[u8; 32], cert: &x509_cert::Certificate) -> Result<Wrap, String> {
    let der = crate::smime::encrypt_mime(ck, std::slice::from_ref(cert))?;
    let id = crate::smime::cert_emails(cert).into_iter().next().unwrap_or_else(|| {
        der::Encode::to_der(cert).map(|d| crate::hex_lower(&d)).unwrap_or_default()
    });
    Ok(Wrap { kind: KIND_SMIME.into(), id, alg: "CMS-AES256-CBC".into(), key: STANDARD_NO_PAD.encode(der) })
}

/// Unwrap an S/MIME wrap with the user's S/MIME identity (`src/smime.rs::load`).
pub fn unwrap_smime(wrap: &Wrap, key: &crate::smime::Key) -> Result<[u8; 32], String> {
    if wrap.kind != KIND_SMIME { return Err("This is not an S/MIME file key.".into()); }
    let der = STANDARD_NO_PAD.decode(&wrap.key).map_err(|_| "The wrapped file key is damaged.".to_string())?;
    let plain = crate::smime::decrypt(&der, &key.cert, &key.key)
        .map_err(|_| "This file key could not be unlocked with the S/MIME key.".to_string())?;
    unwrap_ck(plain)
}

/// Wrap `ck` to an OpenPGP public key (an OpenPGP message, ASCII-armored, as PGP/MIME
/// already uses).
pub fn wrap_pgp(ck: &[u8; 32], recipient: &SignedPublicKey) -> Result<Wrap, String> {
    let armor = pgp_api::encrypt_message(ck, std::slice::from_ref(recipient), None)?;
    let id = pgp_api::public_key_fingerprint(recipient);
    Ok(Wrap { kind: KIND_PGP.into(), id, alg: "PGP-AES256".into(), key: STANDARD_NO_PAD.encode(armor.as_bytes()) })
}

/// Unwrap a PGP wrap with the user's stored OpenPGP secret keys (`src/pgp.rs::load_keys`).
pub fn unwrap_pgp(wrap: &Wrap, keys: &[SignedSecretKey]) -> Result<[u8; 32], String> {
    if wrap.kind != KIND_PGP { return Err("This is not an OpenPGP file key.".into()); }
    if keys.is_empty() { return Err("No OpenPGP key is set.".into()); }
    let payload = STANDARD_NO_PAD.decode(&wrap.key).map_err(|_| "The wrapped file key is damaged.".to_string())?;
    let plain = pgp_api::decrypt_with(&payload, keys)
        .map_err(|_| "This file key could not be unlocked with the OpenPGP key.".to_string())?;
    unwrap_ck(plain)
}

/// The wrap that belongs to the user's own keys, if the container carries one: S/MIME
/// first (the mail identity), then OpenPGP.
pub fn unwrap_own(wraps: &[Wrap], smime: Option<&crate::smime::Key>, pgp_keys: &[SignedSecretKey]) -> Option<[u8; 32]> {
    for w in wraps.iter().filter(|w| w.kind == KIND_SMIME) {
        if let Some(k) = smime {
            if let Ok(ck) = unwrap_smime(w, k) { return Some(ck); }
        }
    }
    for w in wraps.iter().filter(|w| w.kind == KIND_PGP) {
        if let Ok(ck) = unwrap_pgp(w, pgp_keys) { return Some(ck); }
    }
    None
}

/// Wrap `ck` to the user's own S/MIME identity, else their OpenPGP secret key.
/// Until a generated file identity exists, the mail identity is the file identity.
pub fn wrap_own(ck: &[u8; 32]) -> Result<Wrap, String> {
    if let Some(key) = crate::smime::load() {
        return wrap_smime(ck, &key.cert);
    }
    let pgp_keys = pgp_api::load_keys();
    if let Some(secret) = pgp_keys.first() {
        return wrap_pgp(ck, &secret.to_public_key());
    }
    Err("No S/MIME or OpenPGP key is set. Import your S/MIME key or PGP key first, or create a file identity key.".into())
}

/// Wrap `ck` to a recipient already in Settings › Password & sign-in › Recipient keys,
/// preferring their S/MIME certificate, then their OpenPGP key.
pub fn wrap_recipient(ck: &[u8; 32], email: &str) -> Result<Wrap, String> {
    let email = email.trim().to_lowercase();
    if email.is_empty() { return Err("Enter the recipient's email address.".into()); }
    let store = crate::secure_send::store();
    let emails = vec![email.clone()];
    if let Ok(certs) = store.smime_for(&emails) {
        if let Some(cert) = certs.first() { return wrap_smime(ck, cert); }
    }
    if let Ok(keys) = store.pgp_for(&emails) {
        if let Some(key) = keys.first() { return wrap_pgp(ck, key); }
    }
    Err(format!("No S/MIME certificate or OpenPGP public key is stored for {email}. Import one in Settings › Password & sign-in › Recipient keys first."))
}

/// Encrypt a file for the user alone (one self wrap), generating its content key.
pub fn encrypt_for_self(plaintext: &[u8], meta: &crate::encrypted_files::FileMeta) -> Result<Vec<u8>, String> {
    let ck = crate::encrypted_files::generate_key()?;
    let wrap = wrap_own(&ck)?;
    crate::encrypted_files::encrypt_bytes(&ck, plaintext, meta, &[wrap], None)
}

/// Unlock and decrypt a container with the user's own stored S/MIME or OpenPGP key.
pub fn decrypt_for_self(bytes: &[u8]) -> Result<(crate::encrypted_files::FileMeta, zeroize::Zeroizing<Vec<u8>>), String> {
    let env = crate::encrypted_files::read_envelope(bytes)?;
    let smime_key = crate::smime::load();
    let pgp_keys = pgp_api::load_keys();
    let ck = unwrap_own(&env.preamble.wraps, smime_key.as_ref(), &pgp_keys)
        .ok_or_else(|| "No key on this computer can unlock this file.".to_string())?;
    crate::encrypted_files::decrypt_bytes(&ck, bytes)
}

/// Whether the server blob starts with the encrypted-files magic (a small prefix download).
pub fn blob_is_encrypted(c: &crate::jmap::Client, acc: &str, blob: &str, mime: &str) -> bool {
    c.download_prefix(acc, blob, mime, 8).map(|b| crate::encrypted_files::looks_encrypted(&b)).unwrap_or(false)
}

/// Give another recipient access to an encrypted file: unwraps its content key with the
/// user's own key, wraps that key to the recipient, and re-seals the same content and metadata
/// with the extra wrap. Fails if the recipient already has access, has no stored key, or the
/// file is not an encrypted container this computer can open.
pub fn rewrap_add(bytes: &[u8], email: &str) -> Result<Vec<u8>, String> {
    if !crate::encrypted_files::looks_encrypted(bytes) {
        return Err("This file is not an mdmail encrypted file.".into());
    }
    let email = email.trim().to_lowercase();
    if email.is_empty() { return Err("Enter the recipient's email address.".into()); }
    let env = crate::encrypted_files::read_envelope(bytes)?;
    if env.preamble.wraps.iter().any(|w| w.id.eq_ignore_ascii_case(&email) || (w.kind == KIND_SMIME && w.id.to_lowercase() == email)) {
        return Err(format!("{email} already has access to this file."));
    }
    let smime_key = crate::smime::load();
    let pgp_keys = pgp_api::load_keys();
    let ck = unwrap_own(&env.preamble.wraps, smime_key.as_ref(), &pgp_keys)
        .ok_or_else(|| "No key on this computer can unlock this file.".to_string())?;
    let extra = wrap_recipient(&ck, &email)?;
    let (meta, plain) = crate::encrypted_files::decrypt_bytes(&ck, bytes)?;
    let mut wraps = env.preamble.wraps;
    wraps.push(extra);
    crate::encrypted_files::encrypt_bytes(&ck, &plain, &meta, &wraps, env.preamble.folder_key_id.as_deref())
}

/// Download a blob and, when it is an encrypted-files container, decrypt it on this computer.
pub fn download_decrypted(c: &crate::jmap::Client, acc: &str, blob: &str, name: &str, mime: &str) -> Result<Vec<u8>, String> {
    let bytes = c.download_from(acc, blob, name, mime).map_err(|e| e.to_string())?;
    if crate::encrypted_files::looks_encrypted(&bytes) {
        let (_meta, plain) = decrypt_for_self(&bytes)?;
        Ok(plain.to_vec())
    } else {
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap(kind: &str, key: &str) -> Wrap {
        Wrap { kind: kind.into(), id: "x".into(), alg: "test".into(), key: key.into() }
    }

    #[test]
    fn wrong_kind_and_missing_keys_are_clear_errors_before_base64() {
        let smime_kind = wrap(KIND_SMIME, "not-base64");
        assert!(unwrap_pgp(&smime_kind, &[]).unwrap_err().contains("not an OpenPGP file key"));
        let pgp_kind = wrap(KIND_PGP, "not-base64");
        assert!(unwrap_pgp(&pgp_kind, &[]).unwrap_err().contains("No OpenPGP key"));
        assert!(unwrap_own(&[smime_kind, pgp_kind], None, &[]).is_none());
    }

    #[test]
    fn malformed_base64_never_panics() {
        assert!(unwrap_pgp(&wrap(KIND_PGP, "%%%"), &[]).is_err());
    }

    #[test]
    fn sharing_refuses_plain_files_and_existing_recipients_before_keys() {
        assert!(rewrap_add(b"hello", "new@example.test").unwrap_err().contains("not an mdmail encrypted file"));
        let meta = crate::encrypted_files::FileMeta {
            name: "a.txt".into(), mime: "text/plain".into(), size: 0, created: String::new(),
        };
        let mine = Wrap { kind: KIND_SMIME.into(), id: "me@example.test".into(), alg: "test".into(), key: "AAAA".into() };
        let ct = crate::encrypted_files::encrypt_bytes(&[1u8; 32], b"hi", &meta, &[mine], None).unwrap();
        assert!(rewrap_add(&ct, "  ").unwrap_err().contains("Enter the recipient"));
        let e = rewrap_add(&ct, "ME@example.test").unwrap_err();
        assert!(e.contains("already has access"), "{e}");
    }
}
