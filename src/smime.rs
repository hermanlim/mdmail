//! S/MIME (CMS EnvelopedData, RFC 5652) decryption for encrypted-at-rest
//! messages. Stalwart's "encryption at rest" stores a whole message as an
//! `application/pkcs7-mime; smime-type=enveloped-data` part (usually named
//! `smime.p7m`); the reader must decrypt that part and re-parse the inner MIME
//! before it can show anything.
//!
//! The crypto is a straight port of the proven standalone spike (a read-only
//! proof against openssl-generated blobs). Everything here treats input as
//! untrusted and returns clear `String` errors that never contain key
//! material; a failed decrypt leaves the message exactly as the server sent it
//! (no text, the `smime.p7m` attachment still listed).

use std::path::PathBuf;
use std::sync::OnceLock;

use base64::Engine as _;
use cbc::Decryptor;
use cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use cms::content_info::ContentInfo;
use cms::enveloped_data::{EnvelopedData, KeyTransRecipientInfo, RecipientIdentifier, RecipientInfo};
use der::asn1::ObjectIdentifier;
use der::{Decode, Encode};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::{Oaep, Pkcs1v15Encrypt, RsaPrivateKey};
use serde_json::{json, Value};
use sha1::Sha1;
use sha2_0_10::{Digest, Sha256, Sha384, Sha512};
use x509_cert::Certificate;

use crate::jmap::Client;

// ---- OIDs ------------------------------------------------------------------

const OID_ENVELOPED_DATA: &str = "1.2.840.113549.1.7.3";
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_RSAES_OAEP: &str = "1.2.840.113549.1.1.7";
const OID_AES128_CBC: &str = "2.16.840.1.101.3.4.1.2";
const OID_AES256_CBC: &str = "2.16.840.1.101.3.4.1.42";
const OID_SHA1: &str = "1.3.14.3.2.26";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";

fn oid(s: &str) -> ObjectIdentifier {
    s.parse().expect("static OID must parse")
}

/// RFC 4055 OAEP params (`RSASSA-PSS`-style, the `RSAES-OAEP` algorithm identifier's
/// parameters). Decoded only when the parameters are non-empty: an empty `SEQUENCE`
/// means "all defaults" (SHA-1).
#[derive(der::Sequence)]
struct OaepParams {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    hash: Option<spki::AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    mgf: Option<spki::AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    p_source: Option<spki::AlgorithmIdentifierOwned>,
}

// ---- key / cert loading ----------------------------------------------------

/// Parse a certificate from DER, or from a PEM-armoured `-----BEGIN CERTIFICATE-----`.
pub fn certificate(pem_or_der: &[u8]) -> Result<Certificate, String> {
    let text = String::from_utf8_lossy(pem_or_der);
    let der: Vec<u8> = if text.contains("-----BEGIN") {
        let b64: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("-----"))
            .map(|l| l.trim())
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .map_err(|e| format!("certificate base64: {e}"))?
    } else {
        pem_or_der.to_vec()
    };
    Certificate::from_der(&der).map_err(|e| format!("certificate DER: {e}"))
}

/// Parse an RSA private key from PEM (PKCS#8 `BEGIN PRIVATE KEY` or PKCS#1
/// `BEGIN RSA PRIVATE KEY`) or from the raw DER of either. Errors never echo
/// the key bytes.
pub fn private_key(pem_or_der: &[u8]) -> Result<RsaPrivateKey, String> {
    let text = String::from_utf8_lossy(pem_or_der);
    if text.contains("-----BEGIN") {
        if let Ok(k) = RsaPrivateKey::from_pkcs8_pem(&text) {
            return Ok(k);
        }
        if let Ok(k) = RsaPrivateKey::from_pkcs1_pem(&text) {
            return Ok(k);
        }
        return Err("private key is neither PKCS#8 nor PKCS#1 PEM".into());
    }
    if let Ok(k) = RsaPrivateKey::from_pkcs8_der(pem_or_der) {
        return Ok(k);
    }
    if let Ok(k) = RsaPrivateKey::from_pkcs1_der(pem_or_der) {
        return Ok(k);
    }
    Err("private key is neither PKCS#8 nor PKCS#1 DER".into())
}

// ---- pkcs7-mime input decoding ----------------------------------------------

/// Read a pkcs7-mime blob that is raw DER, base64, PEM-armoured base64, or a full
/// MIME `application/pkcs7-mime` message (headers + base64 body), returning the DER.
pub fn read_pkcs7(input: &[u8]) -> Result<Vec<u8>, String> {
    // 1. Straight DER.
    if ContentInfo::from_der(input).is_ok() {
        return Ok(input.to_vec());
    }
    let text = String::from_utf8_lossy(input);
    // 2. Base64 with optional PEM armour: drop `-----` lines and whitespace.
    let armour_stripped: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with("-----"))
        .map(|l| l.trim())
        .collect();
    // 3. Full MIME message: the base64 body after the header/body blank line.
    let mime_body = ["\r\n\r\n", "\n\n"]
        .iter()
        .find_map(|sep| text.find(sep).map(|p| &text[p + sep.len()..]))
        .map(|b| b.lines().map(|l| l.trim()).collect::<String>())
        .unwrap_or_default();

    for candidate in [armour_stripped.as_str(), mime_body.as_str()] {
        if candidate.is_empty() {
            continue;
        }
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(candidate.as_bytes()) {
            if ContentInfo::from_der(&der).is_ok() {
                return Ok(der);
            }
        }
    }
    Err("not a CMS pkcs7-mime blob (neither DER nor base64)".into())
}

// ---- crypto -----------------------------------------------------------------

/// RFC 5280 §4.2.1.2 method (1): SHA-1 over the subjectPublicKey BIT STRING value.
fn subject_key_identifier(cert: &Certificate) -> Vec<u8> {
    Sha1::digest(
        cert.tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes(),
    )
    .to_vec()
}

fn names_equal(a: &x509_cert::name::Name, b: &x509_cert::name::Name) -> bool {
    a.to_der().ok() == b.to_der().ok()
}

/// Find the `KeyTransRecipientInfo` that matches our certificate, by
/// `issuerAndSerialNumber` (default) or `subjectKeyIdentifier`.
fn find_recipient<'a>(env: &'a EnvelopedData, cert: &Certificate) -> Result<&'a KeyTransRecipientInfo, String> {
    let ski = subject_key_identifier(cert);
    for ri in env.recip_infos.0.iter() {
        let RecipientInfo::Ktri(ktri) = ri else { continue };
        match &ktri.rid {
            RecipientIdentifier::IssuerAndSerialNumber(iasn) => {
                if iasn.serial_number == cert.tbs_certificate.serial_number
                    && names_equal(&iasn.issuer, &cert.tbs_certificate.issuer)
                {
                    return Ok(ktri);
                }
            }
            RecipientIdentifier::SubjectKeyIdentifier(ski_ri) => {
                if ski_ri.0.as_bytes() == ski.as_slice() {
                    return Ok(ktri);
                }
            }
        }
    }
    Err("no recipient info matches the supplied certificate".into())
}

/// Recover the content-encryption key by unwrapping `enc_key` with RSA
/// (PKCS#1 v1.5 `rsaEncryption`, or RSAES-OAEP).
fn unwrap_cek(
    key: &RsaPrivateKey,
    key_alg: &ObjectIdentifier,
    key_alg_params: Option<&der::Any>,
    enc_key: &[u8],
) -> Result<Vec<u8>, String> {
    if key_alg == &oid(OID_RSA_ENCRYPTION) {
        // PKCS#1 v1.5 (rsaEncryption). params are NULL or absent.
        return key
            .decrypt(Pkcs1v15Encrypt, enc_key)
            .map_err(|e| format!("RSA PKCS#1 v1.5 unwrap: {e}"));
    }
    if key_alg == &oid(OID_RSAES_OAEP) {
        // Default (empty params) = SHA-1; otherwise read the hash OID.
        let hash_oid = match key_alg_params {
            None => oid(OID_SHA1),
            Some(p) => {
                let params = OaepParams::from_der(&p.to_der().map_err(|e| e.to_string())?)
                    .map_err(|e| format!("OAEP params: {e}"))?;
                params.hash.map(|h| h.oid).unwrap_or_else(|| oid(OID_SHA1))
            }
        };
        let out = if hash_oid == oid(OID_SHA1) {
            key.decrypt(Oaep::new::<Sha1>(), enc_key)
        } else if hash_oid == oid(OID_SHA256) {
            key.decrypt(Oaep::new::<Sha256>(), enc_key)
        } else if hash_oid == oid(OID_SHA384) {
            key.decrypt(Oaep::new::<Sha384>(), enc_key)
        } else if hash_oid == oid(OID_SHA512) {
            key.decrypt(Oaep::new::<Sha512>(), enc_key)
        } else {
            return Err(format!("unsupported OAEP hash {hash_oid}"));
        };
        return out.map_err(|e| format!("RSA OAEP unwrap: {e}"));
    }
    Err(format!("unsupported key-encryption algorithm {key_alg}"))
}

/// AES-CBC decrypt the content (PKCS#7 padding), dispatching on the OID.
fn decrypt_content(alg: &ObjectIdentifier, cek: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>, String> {
    if alg == &oid(OID_AES128_CBC) {
        Decryptor::<aes::Aes128>::new_from_slices(cek, iv)
            .map_err(|e| format!("AES-128 key/iv: {e}"))?
            .decrypt_padded_vec_mut::<Pkcs7>(ct)
            .map_err(|e| format!("AES-128-CBC: {e}"))
    } else if alg == &oid(OID_AES256_CBC) {
        Decryptor::<aes::Aes256>::new_from_slices(cek, iv)
            .map_err(|e| format!("AES-256 key/iv: {e}"))?
            .decrypt_padded_vec_mut::<Pkcs7>(ct)
            .map_err(|e| format!("AES-256-CBC: {e}"))
    } else {
        Err(format!("unsupported content-encryption algorithm {alg}"))
    }
}

/// Decrypt a CMS EnvelopedData `pkcs7-mime` blob (DER, base64, PEM or a full MIME
/// message) with the recipient certificate and RSA private key, returning the
/// inner MIME bytes.
pub fn decrypt(p7m: &[u8], cert: &Certificate, key: &RsaPrivateKey) -> Result<Vec<u8>, String> {
    let der = read_pkcs7(p7m)?;
    let ci = ContentInfo::from_der(&der).map_err(|e| format!("CMS ContentInfo: {e}"))?;
    if ci.content_type != oid(OID_ENVELOPED_DATA) {
        return Err(format!("not an EnvelopedData ContentInfo (contentType = {})", ci.content_type));
    }
    // `content` is [0] EXPLICIT wrapping the EnvelopedData SEQUENCE; re-encode the
    // full TLV so `EnvelopedData::from_der` sees the SEQUENCE tag (see spike NOTES).
    let env = EnvelopedData::from_der(&ci.content.to_der().map_err(|e| e.to_string())?)
        .map_err(|e| format!("EnvelopedData DER: {e}"))?;

    let ktri = find_recipient(&env, cert)?;
    let enc_alg = &ktri.key_enc_alg;
    let cek = unwrap_cek(key, &enc_alg.oid, enc_alg.parameters.as_ref(), ktri.enc_key.as_bytes())?;

    let eci = &env.encrypted_content;
    let content_alg = &eci.content_enc_alg;
    // The AES-CBC IV lives in the contentEncryptionAlgorithm parameters (OCTET STRING).
    let iv = content_alg
        .parameters
        .as_ref()
        .map(|p| p.value().to_vec())
        .ok_or("content-encryption algorithm missing IV parameters")?;
    let ct = eci
        .encrypted_content
        .as_ref()
        .ok_or("detached content not supported (encryptedContent absent)")?;

    decrypt_content(&content_alg.oid, &cek, &iv, ct.as_bytes())
}

// ---- key / cert store -------------------------------------------------------

/// A recipient certificate + RSA private key pair, loaded once and never logged.
#[derive(Clone)]
pub struct Key {
    pub cert: Certificate,
    pub key: RsaPrivateKey,
}

/// Environment overrides: paths to a PEM certificate and PEM private key, so a key
/// can be supplied before any Settings import UI exists. Both must be set.
pub const CERT_ENV: &str = "MDMAIL_SMIME_CERT";
pub const KEY_ENV: &str = "MDMAIL_SMIME_KEY";

static STORE: OnceLock<Option<Key>> = OnceLock::new();

/// Resolve the key/cert from the env override, else `config_dir()/smime/{cert,key}.pem`.
/// `None` when neither is present or either fails to parse (the reader then simply
/// does not decrypt, leaving the message as the server sent it).
fn resolve() -> Option<Key> {
    let (cert_path, key_path) = match (std::env::var(CERT_ENV), std::env::var(KEY_ENV)) {
        (Ok(c), Ok(k)) if !c.is_empty() && !k.is_empty() => (PathBuf::from(c), PathBuf::from(k)),
        _ => {
            let dir = crate::config_dir().join("smime");
            (dir.join("cert.pem"), dir.join("key.pem"))
        }
    };
    let cert = certificate(&std::fs::read(&cert_path).ok()?).ok()?;
    let key = private_key(&std::fs::read(&key_path).ok()?).ok()?;
    Some(Key { cert, key })
}

/// The loaded key/cert, cached for the process lifetime (there is no UI to change it
/// yet in this stage; a change needs a restart). `None` when not configured.
pub fn load() -> Option<&'static Key> {
    STORE.get_or_init(resolve).as_ref()
}

// ---- message-path wiring ----------------------------------------------------

/// The field where a decrypted message keeps the inner MIME's attachments (display
/// only: the inner parts have no JMAP blob ids, so `attachments` keeps the server's
/// `smime.p7m` for forward/export, mirroring `tnef::SHOWN_FIELD`).
pub const SHOWN_FIELD: &str = "_smimeAttachments";

/// The reader downloads and parses a pkcs7-mime part only up to this size.
const MAX_P7M_BYTES: usize = 16 * 1024 * 1024;

fn is_p7m_part(a: &Value) -> bool {
    let name = a["name"].as_str().unwrap_or("").to_ascii_lowercase();
    let mime = a["type"].as_str().unwrap_or("").to_ascii_lowercase();
    name == "smime.p7m" || mime == "application/pkcs7-mime" || mime == "application/x-pkcs7-mime"
}

/// Whether a message carries an `application/pkcs7-mime` part (enveloped-data). The
/// server derives `attachments` from `bodyStructure`, but walk both to be safe.
pub fn is_encrypted(m: &Value) -> bool {
    m["attachments"].as_array().is_some_and(|a| a.iter().any(is_p7m_part))
        || body_structure_has_p7m(&m["bodyStructure"])
}

fn body_structure_has_p7m(part: &Value) -> bool {
    if is_p7m_part(part) {
        return true;
    }
    part["subParts"]
        .as_array()
        .into_iter()
        .flatten()
        .any(body_structure_has_p7m)
}

/// The inner MIME of a decrypted message, in the shapes the reader already renders.
struct Decoded {
    text: Option<String>,
    html: Option<String>,
    attachments: Vec<Value>,
}

/// Re-parse the decrypted inner MIME with `mail-parser`, picking out the text and
/// HTML bodies and the (display-only) attachments. Mirrors the assistant's
/// `message_preview` part walk so the same crate version is used the same way.
fn decode_inner(inner: &[u8]) -> Option<Decoded> {
    use mail_parser::MessageParser;
    let message = MessageParser::new().parse(inner)?;
    let mut out = Decoded { text: None, html: None, attachments: Vec::new() };
    collect_part(message.root_part(), &mut out);
    Some(out)
}

fn collect_part(part: mail_parser::MessagePart<'_>, out: &mut Decoded) {
    let headers = part.headers();
    if part.has_problems()
        || headers.all("Content-Type").count() > 1
        || (headers.get("Content-Type").is_some() && part.content_type().is_none())
    {
        return;
    }
    let mime = part
        .content_type()
        .and_then(|t| t.subtype().map(|s| format!("{}/{}", t.ctype(), s)))
        .unwrap_or_else(|| if part.is_text() { "text/plain".into() } else { "application/octet-stream".into() });
    let attachment = part.is_attachment() || part.attachment_name().is_some() || part.is_message();
    if !attachment && part.is_multipart() {
        for child in part.children() {
            collect_part(child, out);
        }
    } else if !attachment && (mime.eq_ignore_ascii_case("text/plain") || mime.eq_ignore_ascii_case("text/html")) {
        if let Some(text) = part.text() {
            if mime.eq_ignore_ascii_case("text/html") {
                if out.html.is_none() {
                    out.html = Some(text.to_string());
                }
            } else if out.text.is_none() {
                out.text = Some(text.to_string());
            }
        }
    } else {
        let name = part.attachment_name().unwrap_or("attachment").to_string();
        out.attachments
            .push(json!({"name": name, "type": mime, "size": part.decoded_len(), "disposition": "attachment"}));
    }
}

/// Rebuild the reader's body shapes (`textBody`/`htmlBody`/`bodyValues`) and the
/// display attachment list from the decrypted inner MIME. `bodyValues` values carry
/// the same `isTruncated`/`isEncodingProblem` keys the server returns.
fn apply(message: &mut Value, blob: &str, decoded: Decoded) {
    let mut values = serde_json::Map::new();
    if let Some(text) = decoded.text {
        message["textBody"] = json!([{"partId": "smime-text", "type": "text/plain"}]);
        values.insert(
            "smime-text".into(),
            json!({"value": text, "isTruncated": false, "isEncodingProblem": false}),
        );
    }
    if let Some(html) = decoded.html {
        message["htmlBody"] = json!([{"partId": "smime-html", "type": "text/html"}]);
        values.insert(
            "smime-html".into(),
            json!({"value": html, "isTruncated": false, "isEncodingProblem": false}),
        );
    }
    if !values.is_empty() {
        message["bodyValues"] = Value::Object(values);
    }
    if !decoded.attachments.is_empty() {
        let list: Vec<Value> = decoded
            .attachments
            .into_iter()
            .enumerate()
            .map(|(i, mut a)| {
                a["smime"] = json!({"parent": blob, "index": i});
                a
            })
            .collect();
        message[SHOWN_FIELD] = Value::Array(list);
    }
}

/// Decrypt an encrypted-at-rest message on the caller's worker, replacing its empty
/// body with the inner MIME's. Any failure (no key, download error, not decryptable,
/// unparseable inner) leaves `message` untouched — the reader keeps showing the old
/// "no text, smime.p7m attachment" state.
pub fn expand_message(c: &Client, message: &mut Value) {
    if !is_encrypted(message) {
        return;
    }
    let Some(key) = load() else { return };
    let Some(blob) = message["blobId"].as_str().filter(|b| !b.is_empty()).map(str::to_string) else {
        return;
    };
    let Ok(bytes) = c.download_capped(&c.account, &blob, "application/pkcs7-mime", MAX_P7M_BYTES) else {
        return;
    };
    let Ok(inner) = decrypt(&bytes, &key.cert, &key.key) else { return };
    let Some(decoded) = decode_inner(&inner) else { return };
    apply(message, &blob, decoded);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cert() -> Certificate {
        certificate(include_bytes!("../tests/fixtures/smime/cert.pem")).unwrap()
    }

    fn test_key() -> RsaPrivateKey {
        private_key(include_bytes!("../tests/fixtures/smime/key.pem")).unwrap()
    }

    fn dec(p7m: &'static [u8]) -> Result<Vec<u8>, String> {
        decrypt(p7m, &test_cert(), &test_key())
    }

    #[test]
    fn decrypts_aes128_issuer_and_serial_der() {
        assert_eq!(
            dec(include_bytes!("../tests/fixtures/smime/m_128_iss.p7m")).unwrap(),
            include_bytes!("../tests/fixtures/smime/multipart.eml")
        );
    }

    #[test]
    fn decrypts_aes256_issuer_and_serial_der() {
        assert_eq!(
            dec(include_bytes!("../tests/fixtures/smime/m_256_iss.p7m")).unwrap(),
            include_bytes!("../tests/fixtures/smime/multipart.eml")
        );
    }

    #[test]
    fn decrypts_subject_key_identifier_der() {
        assert_eq!(
            dec(include_bytes!("../tests/fixtures/smime/m_128_kid.p7m")).unwrap(),
            include_bytes!("../tests/fixtures/smime/multipart.eml")
        );
    }

    #[test]
    fn decrypts_binary_attachment() {
        assert_eq!(
            dec(include_bytes!("../tests/fixtures/smime/a_256_iss.p7m")).unwrap(),
            include_bytes!("../tests/fixtures/smime/attach.eml")
        );
    }

    #[test]
    fn decrypts_pem_armoured_input() {
        assert_eq!(
            dec(include_bytes!("../tests/fixtures/smime/m_128_iss.pem")).unwrap(),
            include_bytes!("../tests/fixtures/smime/multipart.eml")
        );
    }

    #[test]
    fn decrypts_full_mime_input() {
        assert_eq!(
            dec(include_bytes!("../tests/fixtures/smime/m_128_iss.smime")).unwrap(),
            include_bytes!("../tests/fixtures/smime/multipart.eml")
        );
    }

    #[test]
    fn decrypts_with_pkcs1_key() {
        let key = private_key(include_bytes!("../tests/fixtures/smime/key_pkcs1.pem")).unwrap();
        assert_eq!(
            decrypt(include_bytes!("../tests/fixtures/smime/m_128_iss.p7m"), &test_cert(), &key).unwrap(),
            include_bytes!("../tests/fixtures/smime/multipart.eml")
        );
    }

    #[test]
    fn wrong_certificate_fails_gracefully() {
        let other = certificate(include_bytes!("../tests/fixtures/smime/other_cert.pem")).unwrap();
        let err = decrypt(include_bytes!("../tests/fixtures/smime/m_128_iss.p7m"), &other, &test_key()).unwrap_err();
        assert!(err.contains("no recipient info"), "{err}");
    }

    #[test]
    fn rejects_a_non_pkcs7_input() {
        assert!(dec(include_bytes!("../tests/fixtures/smime/multipart.eml")).is_err());
    }

    #[test]
    fn read_pkcs7_rejects_garbage() {
        assert!(read_pkcs7(b"this is not a pkcs7 blob").is_err());
    }

    #[test]
    fn decode_inner_reads_text_and_html_bodies() {
        let d = decode_inner(include_bytes!("../tests/fixtures/smime/multipart.eml")).unwrap();
        assert_eq!(d.text.as_deref().unwrap().trim(), "Hello plain world.");
        assert!(d.html.as_deref().unwrap().contains("<b>html</b>"));
        assert!(d.attachments.is_empty());
    }

    #[test]
    fn decode_inner_lists_attachments() {
        let d = decode_inner(include_bytes!("../tests/fixtures/smime/attach.eml")).unwrap();
        assert_eq!(d.text.as_deref().unwrap().trim(), "See attached.");
        assert_eq!(d.attachments.len(), 1);
        assert_eq!(d.attachments[0]["name"], "blob.bin");
        assert_eq!(d.attachments[0]["type"], "application/octet-stream");
    }

    #[test]
    fn detects_an_encrypted_message() {
        let encrypted = json!({
            "blobId": "B1",
            "textBody": [],
            "htmlBody": [],
            "bodyValues": {},
            "attachments": [
                {"name": "smime.p7m", "type": "application/pkcs7-mime", "blobId": "P1", "size": 806}
            ]
        });
        assert!(is_encrypted(&encrypted));
        let plain = json!({"attachments": [{"name": "report.pdf", "type": "application/pdf", "blobId": "P2"}]});
        assert!(!is_encrypted(&plain));
    }

    #[test]
    fn detects_an_encrypted_body_structure() {
        let m = json!({
            "bodyStructure": {
                "type": "application/pkcs7-mime",
                "name": "smime.p7m",
                "partId": "1",
                "blobId": "P1"
            }
        });
        assert!(is_encrypted(&m));
    }
}
