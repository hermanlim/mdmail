//! Encrypted outgoing mail: recipient public keys kept on this computer, the raw MIME
//! builder for a message sent with a cryptographically protected body, and the S/MIME /
//! OpenPGP wrapping. Read-side decryption is in `src/smime.rs` and `src/pgp.rs`.
//!
//! Public keys are not secrets: they live in `config_dir()/recipient-keys.json`, keyed by
//! the recipient addresses in their user ids / certificates. A message sent encrypted is
//! built as raw MIME (headers included), uploaded and imported into Sent, then submitted
//! through the same EmailSubmission path as any other send.

use crate::jmap::{Attachment, Client, Outgoing};
use crate::smime::Key as SmimeKey;
use crate::smime::certificate;
use ::pgp::composed::SignedPublicKey;
use der::EncodePem as _;
use rsa::pkcs8::LineEnding;
use serde_json::{json, Value};
use std::path::PathBuf;

/// How the composer encrypts the outgoing message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum EncryptMode {
    #[default]
    None,
    Smime,
    Pgp,
}

impl EncryptMode {
    pub fn header_code(self, sign: bool) -> String {
        match (self, sign) {
            (EncryptMode::None, _) => String::new(),
            (EncryptMode::Smime, false) => "smime".into(),
            (EncryptMode::Smime, true) => "smime+sign".into(),
            (EncryptMode::Pgp, false) => "pgp".into(),
            (EncryptMode::Pgp, true) => "pgp+sign".into(),
        }
    }

    pub fn from_header_code(code: &str) -> (EncryptMode, bool) {
        match code.trim().to_ascii_lowercase().as_str() {
            "smime" => (EncryptMode::Smime, false),
            "smime+sign" | "smime+signature" => (EncryptMode::Smime, true),
            "pgp" => (EncryptMode::Pgp, false),
            "pgp+sign" | "pgp+signature" => (EncryptMode::Pgp, true),
            _ => (EncryptMode::None, false),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            EncryptMode::None => "",
            EncryptMode::Smime => "S/MIME",
            EncryptMode::Pgp => "PGP",
        }
    }
}

// ---------------------------------------------------------------- recipient key store

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientKeyInfo {
    pub id: String,
    pub kind: EncryptMode,
    pub label: String,
    pub emails: Vec<String>,
    pub fingerprint: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredKey {
    id: String,
    kind: EncryptMode,
    label: String,
    emails: Vec<String>,
    fingerprint: String,
    /// ASCII-armored PGP public key, or PEM S/MIME certificate. Public data only.
    key: String,
}

fn default_path() -> PathBuf {
    if let Some(p) = std::env::var_os("MDMAIL_RECIPIENT_KEYS") {
        return PathBuf::from(p);
    }
    crate::config_dir().join("recipient-keys.json")
}

/// The recipient key file (public keys only).
pub fn store() -> KeyStore {
    KeyStore { path: default_path() }
}

pub struct KeyStore {
    path: PathBuf,
}

impl KeyStore {
    pub fn at(path: PathBuf) -> KeyStore {
        KeyStore { path }
    }

    fn read(&self) -> Vec<StoredKey> {
        let Ok(text) = std::fs::read_to_string(&self.path) else { return Vec::new() };
        let Ok(v) = serde_json::from_str::<Value>(&text) else { return Vec::new() };
        v["keys"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|k| {
                let kind = match k["kind"].as_str()? {
                    "pgp" => EncryptMode::Pgp,
                    "smime" => EncryptMode::Smime,
                    _ => return None,
                };
                let emails: Vec<String> = k["emails"].as_array().map(|a| a.iter().filter_map(|e| e.as_str().map(str::to_lowercase)).collect()).unwrap_or_default();
                Some(StoredKey {
                    id: k["id"].as_str()?.to_string(),
                    kind,
                    label: k["label"].as_str().unwrap_or("").to_string(),
                    emails,
                    fingerprint: k["fingerprint"].as_str().unwrap_or("").to_string(),
                    key: k["key"].as_str()?.to_string(),
                })
            })
            .collect()
    }

    fn write(&self, keys: &[StoredKey]) -> Result<(), String> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("Could not save recipient keys: {e}"))?;
        }
        let list: Vec<Value> = keys
            .iter()
            .map(|k| {
                json!({
                    "id": k.id, "kind": match k.kind { EncryptMode::Pgp => "pgp", _ => "smime" },
                    "label": k.label, "emails": k.emails, "fingerprint": k.fingerprint, "key": k.key
                })
            })
            .collect();
        let text = serde_json::to_string_pretty(&json!({ "version": 1, "keys": list })).map_err(|e| e.to_string())?;
        std::fs::write(&self.path, text).map_err(|e| format!("Could not save recipient keys: {e}"))
    }

    pub fn entries(&self) -> Vec<RecipientKeyInfo> {
        self.read()
            .into_iter()
            .map(|k| RecipientKeyInfo { id: k.id, kind: k.kind, label: k.label, emails: k.emails, fingerprint: k.fingerprint })
            .collect()
    }

    /// Import one or more public keys (an armored PGP public or secret key block, or a PEM
    /// or DER S/MIME certificate). A key already stored under the same fingerprint is
    /// replaced. Returns what was imported.
    pub fn import(&self, bytes: &[u8]) -> Result<Vec<RecipientKeyInfo>, String> {
        let text = String::from_utf8_lossy(bytes);
        let mut added: Vec<StoredKey> = Vec::new();
        if text.contains("-----BEGIN PGP") {
            let keys = crate::pgp::parse_public_keys(bytes)?;
            for key in keys {
                let emails = crate::pgp::public_key_emails(&key);
                if emails.is_empty() {
                    return Err("The PGP key has no e-mail address in its user id, so it can't be matched to a recipient.".into());
                }
                let fingerprint = crate::pgp::public_key_fingerprint(&key);
                let armor = key.to_armored_string(Default::default()).map_err(|e| format!("PGP public key armor: {e}"))?;
                added.push(StoredKey {
                    id: format!("pgp-{fingerprint}"),
                    kind: EncryptMode::Pgp,
                    label: crate::pgp::public_key_label(&key),
                    emails,
                    fingerprint,
                    key: armor,
                });
            }
        } else {
            let certs = parse_cert_blocks(bytes)?;
            for cert in certs {
                let emails = crate::smime::cert_emails(&cert);
                if emails.is_empty() {
                    return Err("The certificate has no e-mail address, so it can't be matched to a recipient.".into());
                }
                let der = der::Encode::to_der(&cert).map_err(|e| format!("certificate DER: {e}"))?;
                let digest = <sha2_0_10::Sha256 as sha2_0_10::Digest>::digest(der.as_slice());
                let fingerprint = crate::hex_lower(digest);
                let pem = cert.to_pem(LineEnding::LF).map_err(|e| format!("certificate PEM: {e}"))?;
                added.push(StoredKey {
                    id: format!("smime-{}", &fingerprint[..16.min(fingerprint.len())]),
                    kind: EncryptMode::Smime,
                    label: cert_label(&cert),
                    emails,
                    fingerprint,
                    key: pem,
                });
            }
        }
        if added.is_empty() {
            return Err("No public key or certificate found in that file.".into());
        }
        let mut seen = std::collections::HashSet::new();
        added.retain(|k| seen.insert(k.id.clone()));
        let mut keys = self.read();
        for new in &added {
            keys.retain(|k| k.id != new.id);
            keys.push(new.clone());
        }
        self.write(&keys)?;
        Ok(added.into_iter().map(|k| RecipientKeyInfo { id: k.id, kind: k.kind, label: k.label, emails: k.emails, fingerprint: k.fingerprint }).collect())
    }

    pub fn remove(&self, id: &str) -> bool {
        let mut keys = self.read();
        let before = keys.len();
        keys.retain(|k| k.id != id);
        keys.len() != before && self.write(&keys).is_ok()
    }

    pub fn clear(&self) {
        let _ = self.write(&[]);
    }

    /// The PGP public keys for these recipient addresses (case-insensitive), deduplicated.
    pub fn pgp_for(&self, emails: &[String]) -> Result<Vec<SignedPublicKey>, Vec<String>> {
        let keys = self.read();
        let mut out = Vec::new();
        let mut seen = Vec::new();
        let mut missing = Vec::new();
        for email in emails {
            let e = email.trim().to_lowercase();
            let matches: Vec<&StoredKey> = keys.iter().filter(|k| k.kind == EncryptMode::Pgp && k.emails.iter().any(|x| x == &e)).collect();
            if matches.is_empty() {
                if !missing.contains(&e) { missing.push(e); }
                continue;
            }
            for k in matches {
                if seen.contains(&k.id) { continue; }
                let parsed = crate::pgp::parse_public_keys(k.key.as_bytes()).map_err(|_| vec![format!("Stored PGP key {} could not be read.", k.label)])?;
                for p in parsed {
                    let fp = crate::pgp::public_key_fingerprint(&p);
                    if !seen.contains(&fp) {
                        seen.push(fp);
                        out.push(p);
                    }
                }
            }
        }
        if missing.is_empty() { Ok(out) } else { Err(missing) }
    }

    /// The S/MIME certificates for these recipient addresses (case-insensitive).
    pub fn smime_for(&self, emails: &[String]) -> Result<Vec<x509_cert::Certificate>, Vec<String>> {
        let keys = self.read();
        let mut out: Vec<x509_cert::Certificate> = Vec::new();
        let mut seen: Vec<Vec<u8>> = Vec::new();
        let mut missing = Vec::new();
        for email in emails {
            let e = email.trim().to_lowercase();
            let matches: Vec<&StoredKey> = keys.iter().filter(|k| k.kind == EncryptMode::Smime && k.emails.iter().any(|x| x == &e)).collect();
            if matches.is_empty() {
                if !missing.contains(&e) { missing.push(e); }
                continue;
            }
            for k in matches {
                let cert = certificate(k.key.as_bytes()).map_err(|_| vec![format!("Stored certificate {} could not be read.", k.label)])?;
                let der = der::Encode::to_der(&cert).map_err(|_| vec![format!("Stored certificate {} could not be read.", k.label)])?;
                if !seen.iter().any(|d| *d == der) {
                    seen.push(der);
                    out.push(cert);
                }
            }
        }
        if missing.is_empty() { Ok(out) } else { Err(missing) }
    }
}

fn cert_label(cert: &x509_cert::Certificate) -> String {
    const OID_CN: &str = "2.5.4.3";
    const OID_EMAIL: &str = "1.2.840.113549.1.9.1";
    let oid = |s: &str| s.parse::<der::asn1::ObjectIdentifier>().expect("static OID");
    let attr = |atv: &x509_cert::attr::AttributeTypeAndValue| -> Option<String> {
        use der::asn1::{Ia5String, PrintableString, Utf8StringRef};
        if let Ok(s) = atv.value.decode_as::<Utf8StringRef>() { return Some(s.as_str().to_string()); }
        if let Ok(s) = atv.value.decode_as::<PrintableString>() { return Some(s.as_str().to_string()); }
        if let Ok(s) = atv.value.decode_as::<Ia5String>() { return Some(s.as_str().to_string()); }
        None
    };
    let (mut cn, mut email) = (None, None);
    for rdn in &cert.tbs_certificate.subject.0 {
        for atv in rdn.0.iter() {
            if atv.oid == oid(OID_CN) && cn.is_none() { cn = attr(atv); }
            else if atv.oid == oid(OID_EMAIL) && email.is_none() { email = attr(atv); }
        }
    }
    match (cn, email) {
        (Some(c), Some(e)) => format!("{c} <{e}>"),
        (None, Some(e)) => e,
        (Some(c), None) => c,
        (None, None) => "(certificate)".into(),
    }
}

fn parse_cert_blocks(bytes: &[u8]) -> Result<Vec<x509_cert::Certificate>, String> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    let begin = "-----BEGIN CERTIFICATE-----";
    let end = "-----END CERTIFICATE-----";
    if text.contains(begin) {
        let mut rest = text.as_ref();
        while let Some(start) = rest.find(begin) {
            let tail = &rest[start..];
            let stop = tail.find(end).ok_or_else(|| "The certificate block is not closed.".to_string())?;
            let block = &tail[..stop + end.len()];
            out.push(certificate(block.as_bytes())?);
            rest = &tail[stop + end.len()..];
        }
    } else {
        out.push(certificate(bytes).map_err(|_| "That file is neither a PGP public key nor an S/MIME certificate.".to_string())?);
    }
    if out.is_empty() {
        return Err("No certificate found in that file.".into());
    }
    Ok(out)
}

// ---------------------------------------------------------------- MIME building

fn escape_param(s: &str) -> String {
    crate::mdn::strip_header_controls(s).replace('\\', "\\\\").replace('"', "\\\"")
}

fn enc_header(s: &str) -> String { crate::mdn::encode_header_word(s) }

fn addr_line(list: &[Value]) -> String {
    list.iter()
        .filter_map(|a| {
            let email = a["email"].as_str()?.trim();
            if email.is_empty() { return None; }
            let name = a["name"].as_str().unwrap_or("");
            Some(if name.trim().is_empty() { email.to_string() } else { format!("{} <{email}>", crate::mdn::display_name(name)) })
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn ensure_id(s: &str) -> String {
    let t = crate::mdn::header_atom(s);
    if t.is_empty() { return t; }
    if t.starts_with('<') { t } else { format!("<{t}>") }
}

fn boundary(token: &str, tag: &str) -> String {
    format!("----=_md_{tag}_{}", token.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.').collect::<String>())
}

fn b64(data: &[u8]) -> String { crate::mdn::base64_body_bytes(data) }

/// The inner MIME entity of the message: text, or multipart/alternative with the HTML
/// part (and its cid: images in a multipart/related), with attachments in a
/// multipart/mixed. Always ends with CRLF; its bytes are what gets signed and/or encrypted.
fn build_body_entity(c: &Client, o: &Outgoing, token: &str) -> Result<Vec<u8>, String> {
    let text_part = format!(
        "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
        b64(o.text.as_bytes())
    );
    let body = if let Some(html) = &o.html {
        let refs = {
            let _mode = o.rich_compose.map(crate::compose::RichEditorScope::for_mode);
            crate::rte::html::cid_references(html)
        };
        let used: Vec<&(String, Attachment)> = o.inline.iter().filter(|(cid, _)| refs.contains(cid)).collect();
        let html_part = format!(
            "Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            b64(html.as_bytes())
        );
        let html_entity = if used.is_empty() {
            html_part
        } else {
            let rb = boundary(token, "rel");
            let mut s = format!("Content-Type: multipart/related; boundary=\"{rb}\"\r\n\r\n--{rb}\r\n{html_part}");
            for (cid, a) in &used {
                let data = c.download(&a.blob_id, &a.name, &a.mime).map_err(|e| format!("Could not read inline image {}: {e}", a.name))?;
                let name = escape_param(&a.name);
                s.push_str(&format!(
                    "--{rb}\r\nContent-Type: {}; name=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: inline; filename=\"{name}\"\r\nContent-ID: <{cid}>\r\n\r\n{}\r\n",
                    a.mime,
                    b64(&data)
                ));
            }
            s.push_str(&format!("--{rb}--\r\n"));
            s
        };
        let ab = boundary(token, "alt");
        format!(
            "Content-Type: multipart/alternative; boundary=\"{ab}\"\r\n\r\n--{ab}\r\n{text_part}--{ab}\r\n{html_entity}--{ab}--\r\n"
        )
    } else {
        text_part
    };
    if o.attachments.is_empty() {
        return Ok(body.into_bytes());
    }
    let mb = boundary(token, "mix");
    let mut out = format!("Content-Type: multipart/mixed; boundary=\"{mb}\"\r\n\r\n--{mb}\r\n{body}");
    for a in &o.attachments {
        let data = c.download(&a.blob_id, &a.name, &a.mime).map_err(|e| format!("Could not read attachment {}: {e}", a.name))?;
        let name = escape_param(&a.name);
        out.push_str(&format!(
            "--{mb}\r\nContent-Type: {}; name=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"{name}\"\r\n\r\n{}\r\n",
            a.mime,
            b64(&data)
        ));
    }
    out.push_str(&format!("--{mb}--\r\n"));
    Ok(out.into_bytes())
}

fn pgp_mime_wrapper(armored: &str, outer_headers: &str) -> String {
    let token = crate::mdn::random_token().replace('.', "_");
    let b = format!("----=_md_enc_{token}");
    let armored_crlf = armored.replace("\r\n", "\n").replace('\n', "\r\n");
    format!(
        "{outer_headers}MIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\";\r\n\tboundary=\"{b}\"\r\n\r\n--{b}\r\nContent-Type: application/pgp-encrypted\r\nContent-Description: PGP/MIME version identification\r\n\r\nVersion: 1\r\n\r\n--{b}\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\nContent-Description: OpenPGP encrypted message\r\nContent-Disposition: inline; filename=\"encrypted.asc\"\r\nContent-Transfer-Encoding: 7bit\r\n\r\n{armored_crlf}\r\n--{b}--\r\n"
    )
}

fn smime_wrapper(der: &[u8], outer_headers: &str) -> String {
    format!(
        "{outer_headers}MIME-Version: 1.0\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"smime.p7m\"\r\n\r\n{}\r\n",
        b64(der)
    )
}

/// Build the complete raw RFC 5322 message for an encrypted send: headers (From/To/Cc/
/// Subject/Date/Message-ID/threading and the composer's header options), body entity,
/// signed if asked, then encrypted for every recipient (To, Cc, Bcc and identity Bcc).
pub fn build_encrypted_message(
    c: &Client,
    o: &Outgoing,
    ident: &Value,
    username: &str,
    extra_bcc: &[String],
    now: chrono::DateTime<chrono::Utc>,
    token: &str,
) -> Result<Vec<u8>, String> {
    if o.encrypt == EncryptMode::None {
        return Err("No encryption is selected for this message.".into());
    }
    let to = crate::jmap::parse_addresses(&o.to);
    let cc = crate::jmap::parse_addresses(&o.cc);
    let bcc = crate::jmap::parse_addresses(&o.bcc);
    let from = crate::jmap::header_from(o, ident, username);
    let from_email = from["email"].as_str().unwrap_or("").trim().to_string();
    if from_email.is_empty() {
        return Err("The message has no sender address.".into());
    }
    let mut emails: Vec<String> = Vec::new();
    let mut push_rcpt = |e: &str| {
        let e = e.trim().to_lowercase();
        if !e.is_empty() && !emails.contains(&e) { emails.push(e); }
    };
    for a in to.iter().chain(cc.iter()).chain(bcc.iter()) {
        if let Some(e) = a["email"].as_str() { push_rcpt(e); }
    }
    for e in extra_bcc { push_rcpt(e); }
    if emails.is_empty() {
        return Err("Add at least one recipient.".into());
    }

    let domain = from_email.split('@').nth(1).filter(|d| !d.is_empty()).unwrap_or("localhost");
    let safe_token: String = token.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_' || *c == '-').collect();
    let message_id = format!("<enc.{safe_token}@{domain}>");
    let mut headers = String::new();
    headers.push_str(&format!("Date: {}\r\n", crate::mdn::rfc5322_date(now)));
    headers.push_str(&format!(
        "From: {}\r\n",
        if from["name"].as_str().is_some_and(|n| !n.trim().is_empty()) {
            format!("{} <{from_email}>", crate::mdn::display_name(from["name"].as_str().unwrap_or("")))
        } else { from_email.clone() }
    ));
    if !to.is_empty() { headers.push_str(&format!("To: {}\r\n", addr_line(&to))); }
    if !cc.is_empty() { headers.push_str(&format!("Cc: {}\r\n", addr_line(&cc))); }
    headers.push_str(&format!("Subject: {}\r\n", enc_header(&o.subject)));
    headers.push_str(&format!("Message-ID: {message_id}\r\n"));
    if !o.in_reply_to.is_empty() {
        let ids: Vec<String> = o.in_reply_to.iter().map(|s| ensure_id(s)).filter(|s| !s.is_empty()).collect();
        if !ids.is_empty() { headers.push_str(&format!("In-Reply-To: {}\r\n", ids.join(" "))); }
    }
    if !o.references.is_empty() {
        let ids: Vec<String> = o.references.iter().map(|s| ensure_id(s)).filter(|s| !s.is_empty()).collect();
        if !ids.is_empty() { headers.push_str(&format!("References: {}\r\n", ids.join(" "))); }
    }
    if o.read_receipt {
        headers.push_str(&format!("Disposition-Notification-To: {from_email}\r\n"));
    }
    match o.priority {
        1.. => { headers.push_str("X-Priority: 1 (Highest)\r\nImportance: high\r\n"); }
        ..=-1 => { headers.push_str("X-Priority: 5 (Lowest)\r\nImportance: low\r\n"); }
        _ => {}
    }
    if let Some(label) = o.classification {
        use crate::classification::Label;
        let name = label.name().to_ascii_uppercase();
        let colour = match label {
            Label::Public => "#16a34a", Label::Internal => "#2563eb",
            Label::Confidential => "#d97706", Label::StrictlyConfidential => "#dc2626",
        };
        headers.push_str(&format!("SIO-Label: marking=\"{name}\"; fgcolor=#000000; bgcolor={colour}\r\n"));
        if matches!(label, Label::Confidential | Label::StrictlyConfidential) {
            headers.push_str("Sensitivity: Company-Confidential\r\n");
        }
    }

    let inner = build_body_entity(c, o, token)?;
    let raw = match o.encrypt {
        EncryptMode::Pgp => {
            let mut keys = store().pgp_for(&emails).map_err(|missing| {
                format!("No PGP public key for {}. Import one under Settings → Password & sign-in → Recipient keys.", missing.join(", "))
            })?;
            let own = crate::pgp::load_keys();
            for sk in &own {
                let pubkey = sk.to_public_key();
                let fp = crate::pgp::public_key_fingerprint(&pubkey);
                if !keys.iter().any(|k| crate::pgp::public_key_fingerprint(k) == fp) {
                    keys.push(pubkey);
                }
            }
            let signer = if o.sign {
                Some(own.into_iter().next().ok_or("No PGP key is imported to sign with. Import one under Settings → Password & sign-in → PGP key.")?)
            } else { None };
            let armored = crate::pgp::encrypt_message(&inner, &keys, signer.as_ref())?;
            pgp_mime_wrapper(&armored, &headers)
        }
        EncryptMode::Smime => {
            let mut certs = store().smime_for(&emails).map_err(|missing| {
                format!("No S/MIME certificate for {}. Import one under Settings → Password & sign-in → Recipient keys.", missing.join(", "))
            })?;
            let own = crate::smime::load();
            if let Some(k) = &own {
                let der = der::Encode::to_der(&k.cert).map_err(|e| e.to_string())?;
                if !certs.iter().any(|c| der::Encode::to_der(c).ok().as_deref() == Some(der.as_slice())) {
                    certs.push(k.cert.clone());
                }
            }
            let content = if o.sign {
                let key: &SmimeKey = own.as_ref().ok_or("No S/MIME key is imported to sign with. Import one under Settings → Password & sign-in → S/MIME key.")?;
                crate::smime::sign_mime(&inner, key)?
            } else {
                inner
            };
            let der = crate::smime::encrypt_mime(&content, &certs)?;
            smime_wrapper(&der, &headers)
        }
        EncryptMode::None => unreachable!(),
    };
    Ok(raw.into_bytes())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// Serialises tests that use the recipient-key env override (also used by security.rs).
    pub(crate) fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn temp_store(tag: &str) -> (PathBuf, KeyStore) {
        let path = std::env::temp_dir().join(format!("mdmail-rkeys-test-{tag}-{}.json", crate::login_store::new_id()));
        let _ = std::fs::remove_file(&path);
        (path.clone(), KeyStore::at(path))
    }

    #[test]
    fn import_stores_pgp_and_smime_recipient_keys_by_address() {
        let (_path, store) = temp_store("import");
        let pgp = store.import(include_bytes!("../tests/fixtures/pgp/key.asc")).unwrap();
        assert_eq!(pgp.len(), 1);
        assert_eq!(pgp[0].kind, EncryptMode::Pgp);
        assert_eq!(pgp[0].emails, ["pgp-fixture@example.test"]);
        assert!(pgp[0].label.contains("PGP Fixture"));
        let smime = store.import(include_bytes!("../tests/fixtures/send/smime-cert.pem")).unwrap();
        assert_eq!(smime[0].kind, EncryptMode::Smime);
        assert_eq!(smime[0].emails, ["send-smime@example.test"]);
        assert_eq!(store.entries().len(), 2);
        assert_eq!(store.pgp_for(&["pgp-fixture@example.test".into()]).unwrap().len(), 1);
        assert_eq!(store.smime_for(&["SEND-SMIME@example.test".into()]).unwrap().len(), 1);
        let missing = store.pgp_for(&["nobody@example.test".into()]).unwrap_err();
        assert_eq!(missing, ["nobody@example.test".to_string()]);
        assert!(store.remove(&pgp[0].id));
        assert_eq!(store.entries().len(), 1);
        let _ = std::fs::remove_file(_path);
    }

    #[test]
    fn built_pgp_message_is_pgp_mime_and_decrypts_to_the_inner_body() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (path, store) = temp_store("pgp");
        store.import(include_bytes!("../tests/fixtures/pgp/key.asc")).unwrap();
        std::env::set_var("MDMAIL_RECIPIENT_KEYS", &path);
        let c = Client::fake("https://mail.example.test", "a", &[], |_| panic!("no request expected"));
        let o = Outgoing {
            from: "Me <me@example.test>".into(),
            to: "PGP Fixture <pgp-fixture@example.test>".into(),
            subject: "Encrypted hello".into(),
            text: "hello secret".into(),
            encrypt: EncryptMode::Pgp,
            ..Default::default()
        };
        let ident = json!({"id": "i1", "name": "Me", "email": "me@example.test"});
        let raw = build_encrypted_message(&c, &o, &ident, "me@example.test", &[], chrono::Utc::now(), "tok1").unwrap();
        if let Ok(path) = std::env::var("MDMAIL_TEST_DUMP_PGP") { let _ = std::fs::write(path, &raw); }
        let text = String::from_utf8_lossy(&raw);
        assert!(text.starts_with("Date: "), "{text}");
        assert!(text.contains("\r\nTo: PGP Fixture <pgp-fixture@example.test>\r\n"), "{text}");
        assert!(text.contains("Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\";"), "{text}");
        assert!(text.contains("-----BEGIN PGP MESSAGE-----"), "{text}");
        let parsed = mail_parser::MessageParser::new().parse(&raw).unwrap();
        assert_eq!(parsed.subject(), Some("Encrypted hello"));
        fn payload(part: mail_parser::MessagePart<'_>) -> Option<Vec<u8>> {
            let decoded = part.decoded();
            if decoded.starts_with(b"-----BEGIN PGP MESSAGE-----") { return Some(decoded.into_owned()); }
            if part.is_multipart() {
                for child in part.children() { if let Some(p) = payload(child) { return Some(p); } }
            }
            None
        }
        let encrypted = payload(parsed.root_part()).expect("pgp message part");
        let secret = crate::pgp::parse_keys(include_bytes!("../tests/fixtures/pgp/key.asc")).unwrap();
        let inner = crate::pgp::decrypt_with(&encrypted, &secret).unwrap();
        let inner = String::from_utf8_lossy(&inner);
        assert!(inner.contains("Content-Type: text/plain; charset=utf-8"), "{inner}");
        assert!(inner.contains(&crate::mdn::base64_body("hello secret")), "{inner}");
        std::env::remove_var("MDMAIL_RECIPIENT_KEYS");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn built_smime_message_is_enveloped_data_and_decrypts() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (path, store) = temp_store("smime");
        store.import(include_bytes!("../tests/fixtures/send/smime-cert.pem")).unwrap();
        std::env::set_var("MDMAIL_RECIPIENT_KEYS", &path);
        let c = Client::fake("https://mail.example.test", "a", &[], |_| panic!("no request expected"));
        let o = Outgoing {
            from: "Me <me@example.test>".into(),
            to: "Send Fixture <send-smime@example.test>".into(),
            subject: "Encrypted hello".into(),
            text: "hello smime".into(),
            encrypt: EncryptMode::Smime,
            ..Default::default()
        };
        let ident = json!({"id": "i1", "name": "Me", "email": "me@example.test"});
        let raw = build_encrypted_message(&c, &o, &ident, "me@example.test", &[], chrono::Utc::now(), "tok2").unwrap();
        if let Ok(path) = std::env::var("MDMAIL_TEST_DUMP_SMIME") { let _ = std::fs::write(path, &raw); }
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("Content-Type: application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\""), "{text}");
        let cert = crate::smime::certificate(include_bytes!("../tests/fixtures/send/smime-cert.pem")).unwrap();
        let key = crate::smime::private_key(include_bytes!("../tests/fixtures/send/smime-key.pem")).unwrap();
        let inner = crate::smime::decrypt(&raw, &cert, &key).unwrap();
        let inner = String::from_utf8_lossy(&inner);
        assert!(inner.contains("Content-Type: text/plain; charset=utf-8"), "{inner}");
        assert!(inner.contains(&crate::mdn::base64_body("hello smime")), "{inner}");
        std::env::remove_var("MDMAIL_RECIPIENT_KEYS");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn imports_several_certificates_from_one_file() {
        let (_path, store) = temp_store("multi");
        let mut both = include_bytes!("../tests/fixtures/send/smime-cert.pem").to_vec();
        both.extend_from_slice(b"\n");
        both.extend_from_slice(include_bytes!("../tests/fixtures/send/smime-cert2.pem"));
        let added = store.import(&both).unwrap();
        assert_eq!(added.len(), 2);
        let all: Vec<String> = added.iter().flat_map(|k| k.emails.clone()).collect();
        assert_eq!(all, ["send-smime@example.test", "second@example.test"]);
        assert_eq!(store.entries().len(), 2);
        let _ = std::fs::remove_file(_path);
    }
}
