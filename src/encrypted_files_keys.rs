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
}
