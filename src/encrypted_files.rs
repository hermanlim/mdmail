//! Encrypted Files container format (`MDME1`): client-side encryption for mdmail's Files.
//! See `docs/ENCRYPTED-FILES-PLAN.md`.
//!
//! Layout:
//!   magic "MDME1\0\0\0" (8) | version (1) | alg (1) | flags (2) | pre_len u32 LE | pre JSON
//!   header_len u32 LE | header ciphertext (AEAD, CK, AAD = pre bytes)
//!   chunks: u32 LE ciphertext_len | ciphertext (AEAD, CK, nonce = chunkNonce + chunk index)
//!   end marker: u32 LE 0
//!
//! The clear preamble carries the recipient wraps (each a wrapped copy of the 256-bit
//! content key), the chunk size and the nonces; the file metadata is in the encrypted header.
//! AES-256-GCM comes from `ring`, which mdmail already links. Key wrapping (S/MIME / PGP /
//! X25519) lives elsewhere and produces/consumes `Wrap::key`; this module only seals and
//! opens containers with a 32-byte content key.
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 8] = b"MDME1\0\0\0";

/// Whether a downloaded blob starts with the encrypted-files magic.
pub fn looks_encrypted(bytes: &[u8]) -> bool { bytes.len() >= 8 && &bytes[..8] == MAGIC }
pub const VERSION: u8 = 1;
pub const ALG_AES_256_GCM: u8 = 1;
pub const CHUNK_DEFAULT: usize = 1024 * 1024;
pub const CHUNK_MIN: usize = 16 * 1024;
pub const CHUNK_MAX: usize = 16 * 1024 * 1024;
pub const PREAMBLE_MAX: usize = 256 * 1024;
pub const HEADER_MAX: usize = 256 * 1024;
pub const WRAPS_MAX: usize = 64;
const TAG: usize = 16;

/// One wrapped copy of the file's content key. `kind` is "smime", "pgp", "x25519" or
/// "folder"; `key` is the wrapped key bytes, base64 (no padding).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wrap {
    #[serde(rename = "type")]
    pub kind: String,
    pub id: String,
    pub alg: String,
    pub key: String,
}

/// Clear preamble: what a reader needs before it can choose and unwrap a key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preamble {
    pub v: u8,
    pub alg: String,
    #[serde(rename = "chunkSize")]
    pub chunk_size: u32,
    #[serde(rename = "headerNonce")]
    pub header_nonce: String,
    #[serde(rename = "chunkNonce")]
    pub chunk_nonce: String,
    #[serde(rename = "folderKeyId", default, skip_serializing_if = "Option::is_none")]
    pub folder_key_id: Option<String>,
    pub wraps: Vec<Wrap>,
}

/// File metadata held in the encrypted header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub created: String,
}

/// A sealed container's clear preamble and encrypted header bytes, for choosing a wrap
/// without decrypting the payload first.
pub struct Envelope {
    pub preamble: Preamble,
    pub header: Vec<u8>,
}

/// A random 256-bit content key.
pub fn generate_key() -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|_| "The system random number generator failed.".to_string())?;
    Ok(key)
}

fn key_of(bytes: &[u8; 32]) -> Result<LessSafeKey, String> {
    UnboundKey::new(&AES_256_GCM, bytes).map(LessSafeKey::new).map_err(|_| "Could not initialize encryption.".into())
}

/// Chunk nonce: the per-file 96-bit base, with its last 4 bytes incremented by the chunk
/// index (wrapping). Unique for every chunk of a file under one key.
fn chunk_nonce(base: &[u8; 12], index: u64) -> [u8; 12] {
    let mut n = *base;
    let low = u32::from_le_bytes([base[8], base[9], base[10], base[11]])
        .wrapping_add(index as u32);
    n[8..12].copy_from_slice(&low.to_le_bytes());
    n
}

fn decode_nonce(text: &str, what: &str) -> Result<[u8; 12], String> {
    STANDARD_NO_PAD.decode(text).ok().and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("The encrypted file has an invalid {what}."))
}

fn meta_json(meta: &FileMeta) -> Result<Vec<u8>, String> {
    serde_json::to_vec(meta).map_err(|e| format!("Could not encode the file metadata: {e}"))
}

fn check_meta(meta: &FileMeta) -> Result<(), String> {
    if meta.name.is_empty() || meta.name.len() > 1024 || meta.name.contains('\0') {
        return Err("The file name is not valid for an encrypted file.".into());
    }
    if meta.mime.len() > 255 || meta.mime.contains(['\r', '\n', '\0']) {
        return Err("The file type is not valid for an encrypted file.".into());
    }
    if meta.created.len() > 64 { return Err("The timestamp is too long.".into()); }
    Ok(())
}

fn check_preamble(pre: &Preamble) -> Result<(), String> {
    if pre.v != VERSION || pre.alg != "AES-256-GCM" {
        return Err("This encrypted file needs a newer mdmail (unsupported container).".into());
    }
    let cs = pre.chunk_size as usize;
    if !(CHUNK_MIN..=CHUNK_MAX).contains(&cs) {
        return Err("The encrypted file has an unsupported chunk size.".into());
    }
    if pre.wraps.len() > WRAPS_MAX {
        return Err("The encrypted file has too many recipient keys.".into());
    }
    if let Some(id) = &pre.folder_key_id {
        if id.len() > 256 { return Err("The encrypted file has an invalid folder key id.".into()); }
    }
    Ok(())
}

fn build_pre(meta: &FileMeta, wraps: &[Wrap], folder_key_id: Option<&str>,
             header_nonce: &[u8; 12], chunk_nonce_base: &[u8; 12], chunk_size: usize) -> Result<Vec<u8>, String> {
    check_meta(meta)?;
    if wraps.len() > WRAPS_MAX { return Err("Too many recipient keys (at most 64).".into()); }
    if wraps.iter().any(|w| w.kind.is_empty() || w.id.len() > 1024 || w.key.len() > 8192 || w.alg.is_empty()) {
        return Err("A recipient key entry is not valid.".into());
    }
    let pre = Preamble {
        v: VERSION,
        alg: "AES-256-GCM".into(),
        chunk_size: chunk_size as u32,
        header_nonce: STANDARD_NO_PAD.encode(header_nonce),
        chunk_nonce: STANDARD_NO_PAD.encode(chunk_nonce_base),
        folder_key_id: folder_key_id.map(str::to_owned),
        wraps: wraps.to_vec(),
    };
    let bytes = serde_json::to_vec(&pre).map_err(|e| format!("Could not encode the file envelope: {e}"))?;
    if bytes.len() > PREAMBLE_MAX { return Err("The recipient list is too large.".into()); }
    Ok(bytes)
}

fn prefix_of(pre_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + pre_bytes.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&[VERSION, ALG_AES_256_GCM, 0, 0]);
    out.extend_from_slice(&(pre_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(pre_bytes);
    out
}

fn seal_chunk(key: &LessSafeKey, base: &[u8; 12], index: u64, aad: &[u8], chunk: &[u8]) -> Result<Vec<u8>, String> {
    let mut buf = Zeroizing::new(Vec::with_capacity(chunk.len() + TAG));
    buf.extend_from_slice(chunk);
    let n = chunk_nonce(base, index);
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(n), Aad::from(aad), &mut *buf)
        .map_err(|_| "Could not encrypt the file.".to_string())?;
    Ok(buf.to_vec())
}

fn open_chunk(key: &LessSafeKey, base: &[u8; 12], index: u64, aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if ct.len() < TAG { return Err("The encrypted file is damaged.".into()); }
    let mut buf = Zeroizing::new(ct.to_vec());
    let n = chunk_nonce(base, index);
    let pt = key.open_in_place(Nonce::assume_unique_for_key(n), Aad::from(aad), &mut *buf)
        .map_err(|_| "The encrypted file is damaged or the key is wrong.".to_string())?;
    Ok(Zeroizing::new(pt.to_vec()))
}

/// Encrypt `plaintext` into a `MDME1` container with `content_key`. `wraps` are the
/// recipient copies of that key (at least the owner's, produced by the caller's key wrapper).
pub fn encrypt_bytes(content_key: &[u8; 32], plaintext: &[u8], meta: &FileMeta, wraps: &[Wrap],
                     folder_key_id: Option<&str>) -> Result<Vec<u8>, String> {
    let mut header_nonce = [0u8; 12];
    let mut chunk_nonce_base = [0u8; 12];
    getrandom::fill(&mut header_nonce).map_err(|_| "The system random number generator failed.".to_string())?;
    getrandom::fill(&mut chunk_nonce_base).map_err(|_| "The system random number generator failed.".to_string())?;
    encrypt_with(content_key, plaintext, meta, wraps, folder_key_id, &header_nonce, &chunk_nonce_base, CHUNK_DEFAULT)
}

/// The deterministic core of [`encrypt_bytes`], with the nonces and chunk size supplied
/// (used by tests and fixed test vectors).
#[allow(clippy::too_many_arguments)]
fn encrypt_with(content_key: &[u8; 32], plaintext: &[u8], meta: &FileMeta, wraps: &[Wrap],
                folder_key_id: Option<&str>, header_nonce: &[u8; 12], chunk_nonce_base: &[u8; 12],
                chunk_size: usize) -> Result<Vec<u8>, String> {
    if !(CHUNK_MIN..=CHUNK_MAX).contains(&chunk_size) { return Err("Unsupported chunk size.".into()); }
    let mut meta = meta.clone();
    meta.size = plaintext.len() as u64;
    let pre_bytes = build_pre(&meta, wraps, folder_key_id, header_nonce, chunk_nonce_base, chunk_size)?;
    let prefix = prefix_of(&pre_bytes);
    let key = key_of(content_key)?;

    let mut h = Zeroizing::new(meta_json(&meta)?);
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(*header_nonce), Aad::from(prefix.as_slice()), &mut *h)
        .map_err(|_| "Could not encrypt the file metadata.".to_string())?;
    if h.len() > HEADER_MAX { return Err("The encrypted file header is too large.".into()); }

    let mut out = Vec::with_capacity(prefix.len() + 4 + h.len() + plaintext.len() + 4096);
    out.extend_from_slice(&prefix);
    out.extend_from_slice(&(h.len() as u32).to_le_bytes());
    out.extend_from_slice(&h);

    // chunks bind to the prefix and the encrypted header so a header from another file fails
    let mut aad = Vec::with_capacity(prefix.len() + h.len());
    aad.extend_from_slice(&prefix);
    aad.extend_from_slice(&h);
    let mut index = 0u64;
    for chunk in plaintext.chunks(chunk_size) {
        let ct = seal_chunk(&key, chunk_nonce_base, index, &aad, chunk)?;
        out.extend_from_slice(&(ct.len() as u32).to_le_bytes());
        out.extend_from_slice(&ct);
        index += 1;
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    Ok(out)
}

/// Parse only the clear preamble and encrypted header of a container.
pub fn read_envelope(bytes: &[u8]) -> Result<Envelope, String> {
    if bytes.len() < 16 || &bytes[..8] != MAGIC {
        return Err("This is not an mdmail encrypted file.".into());
    }
    if bytes[8] != VERSION || bytes[9] != ALG_AES_256_GCM {
        return Err("This encrypted file needs a newer mdmail (unsupported container).".into());
    }
    if bytes[10] != 0 || bytes[11] != 0 {
        return Err("The encrypted file uses unknown flags.".into());
    }
    let pre_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    if pre_len == 0 || pre_len > PREAMBLE_MAX || bytes.len() < 16 + pre_len + 4 {
        return Err("The encrypted file is damaged.".into());
    }
    let pre_bytes = &bytes[16..16 + pre_len];
    let preamble: Preamble = serde_json::from_slice(pre_bytes)
        .map_err(|_| "The encrypted file has an invalid envelope.".to_string())?;
    check_preamble(&preamble)?;
    let hl_at = 16 + pre_len;
    let header_len = u32::from_le_bytes(bytes[hl_at..hl_at + 4].try_into().unwrap()) as usize;
    if header_len < TAG || header_len > HEADER_MAX || bytes.len() < hl_at + 4 + header_len {
        return Err("The encrypted file is damaged.".into());
    }
    let header = bytes[hl_at + 4..hl_at + 4 + header_len].to_vec();
    Ok(Envelope { preamble, header })
}

/// Decrypt a container with its content key. Returns the metadata and the plaintext.
pub fn decrypt_bytes(content_key: &[u8; 32], bytes: &[u8]) -> Result<(FileMeta, Zeroizing<Vec<u8>>), String> {
    let env = read_envelope(bytes)?;
    let pre_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
    let pre_bytes = &bytes[16..16 + pre_len];
    let prefix = &bytes[..16 + pre_len];
    let key = key_of(content_key)?;
    let header_nonce = decode_nonce(&env.preamble.header_nonce, "header nonce")?;
    let mut h = Zeroizing::new(env.header.clone());
    let plain_meta = key.open_in_place(Nonce::assume_unique_for_key(header_nonce), Aad::from(prefix), &mut *h)
        .map_err(|_| "The encrypted file is damaged or the key is wrong.".to_string())?;
    let meta: FileMeta = serde_json::from_slice(plain_meta)
        .map_err(|_| "The encrypted file has an invalid header.".to_string())?;
    check_meta(&meta)?;
    let chunk_size = env.preamble.chunk_size as usize;
    let base = decode_nonce(&env.preamble.chunk_nonce, "chunk nonce")?;

    let mut aad = Vec::with_capacity(prefix.len() + env.header.len());
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(&env.header);
    let mut at = 16 + pre_len + 4 + env.header.len();
    let mut out = Zeroizing::new(Vec::with_capacity(meta.size as usize));
    let mut index = 0u64;
    loop {
        if bytes.len() < at + 4 { return Err("The encrypted file is truncated.".into()); }
        let len = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        at += 4;
        if len == 0 { break; }
        if len < TAG || len - TAG > chunk_size || bytes.len() < at + len {
            return Err("The encrypted file is damaged.".into());
        }
        let pt = open_chunk(&key, &base, index, &aad, &bytes[at..at + len])?;
        out.extend_from_slice(&pt);
        if out.len() as u64 > meta.size { return Err("The encrypted file is damaged.".into()); }
        at += len;
        index += 1;
    }
    if at != bytes.len() { return Err("The encrypted file has trailing data or a bad end marker.".into()); }
    if out.len() as u64 != meta.size { return Err("The encrypted file is truncated.".into()); }
    Ok((meta, out))
}

/// A readable error for a locked file: find the wrap for `kind`/`id` in the preamble.
pub fn find_wrap<'a>(env: &'a Envelope, kind: &str, id: &str) -> Option<&'a Wrap> {
    env.preamble.wraps.iter().find(|w| w.kind == kind && w.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> [u8; 32] { [byte; 32] }
    fn wrap(kind: &str, id: &str) -> Wrap {
        Wrap { kind: kind.into(), id: id.into(), alg: "test".into(), key: STANDARD_NO_PAD.encode([7u8; 32]) }
    }
    fn meta(name: &str) -> FileMeta {
        FileMeta { name: name.into(), mime: "application/pdf".into(), size: 0, created: "2027-01-01T00:00:00Z".into() }
    }

    #[test]
    fn round_trips_at_every_size_around_chunk_boundaries() {
        let k = key(11);
        let wraps = [wrap("smime", "me@example.test")];
        for size in [0usize, 1, 15, 16, CHUNK_MIN - 1, CHUNK_MIN, CHUNK_MIN + 1, CHUNK_MIN * 2 + 7] {
            let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let ct = encrypt_bytes(&k, &data, &meta("report.pdf"), &wraps, None).unwrap();
            assert_eq!(&ct[..8], MAGIC);
            assert!(!ct.windows(8).any(|w| w == b"report.p"), "metadata is not in the clear");
            let (m, pt) = decrypt_bytes(&k, &ct).unwrap();
            assert_eq!(pt.as_slice(), data.as_slice(), "round trip {size}");
            assert_eq!(m.name, "report.pdf");
            assert_eq!(m.size, size as u64);
            assert_eq!(m.mime, "application/pdf");
            assert_eq!(read_envelope(&ct).unwrap().preamble.wraps, wraps);
        }
    }

    #[test]
    fn a_fixed_nonce_seals_the_same_bytes_and_random_nonces_differ() {
        let k = key(3);
        let wraps = [wrap("pgp", "FINGERPRINT")];
        let m = meta("note.txt");
        let a = encrypt_with(&k, b"hello", &m, &wraps, None, &[1u8; 12], &[2u8; 12], CHUNK_MIN).unwrap();
        let b = encrypt_with(&k, b"hello", &m, &wraps, None, &[1u8; 12], &[2u8; 12], CHUNK_MIN).unwrap();
        assert_eq!(a, b);
        let c = encrypt_bytes(&k, b"hello", &m, &wraps, None).unwrap();
        assert_ne!(a, c);
        let d = encrypt_with(&k, b"hello", &m, &wraps, None, &[1u8; 12], &[3u8; 12], CHUNK_MIN).unwrap();
        assert_ne!(a, d, "a new chunk nonce base changes the payload");
        let e = encrypt_with(&k, b"hello", &m, &wraps, None, &[4u8; 12], &[2u8; 12], CHUNK_MIN).unwrap();
        assert_ne!(a, e, "a new header nonce changes the header");
    }

    #[test]
    fn wrong_key_and_every_kind_of_tampering_fail() {
        let k = key(9);
        let data = vec![0xABu8; CHUNK_MIN * 2 + 100];
        let ct = encrypt_bytes(&k, &data, &meta("a.bin"), &[wrap("smime", "me")], None).unwrap();
        assert!(decrypt_bytes(&key(10), &ct).is_err(), "wrong key");
        for pos in [0usize, 7, 8, 9, 10, 12, 15, 20, 30, ct.len() / 2, ct.len() - 5, ct.len() - 1] {
            let mut bad = ct.clone();
            bad[pos] ^= 1;
            assert!(decrypt_bytes(&k, &bad).is_err(), "flip at {pos}");
        }
        for n in [0usize, 8, 15, 16, ct.len() / 2, ct.len() - 1] {
            assert!(decrypt_bytes(&k, &ct[..n]).is_err(), "truncated to {n}");
        }
        let mut extra = ct.clone();
        extra.extend_from_slice(b"junk");
        assert!(decrypt_bytes(&k, &extra).is_err(), "trailing data");
        let mut bad_magic = ct.clone();
        bad_magic[0] = b'X';
        assert!(decrypt_bytes(&k, &bad_magic).is_err());
        let mut bad_ver = ct.clone();
        bad_ver[8] = 2;
        assert!(decrypt_bytes(&k, &bad_ver).is_err());
    }

    #[test]
    fn reordered_or_duplicated_chunks_fail() {
        let k = key(5);
        let data = vec![0x55u8; CHUNK_MIN * 2];
        let ct = encrypt_bytes(&k, &data, &meta("two.bin"), &[wrap("smime", "me")], None).unwrap();
        let env = read_envelope(&ct).unwrap();
        let pre_len = u32::from_le_bytes(ct[12..16].try_into().unwrap()) as usize;
        let at = 16 + pre_len + 4 + env.header.len();
        let first_len = u32::from_le_bytes(ct[at..at + 4].try_into().unwrap()) as usize;
        let first = &ct[at..at + 4 + first_len];
        let second_at = at + 4 + first_len;
        let second_len = u32::from_le_bytes(ct[second_at..second_at + 4].try_into().unwrap()) as usize;
        let second = &ct[second_at..second_at + 4 + second_len];
        let mut swapped = Vec::new();
        swapped.extend_from_slice(&ct[..at]);
        swapped.extend_from_slice(second);
        swapped.extend_from_slice(first);
        swapped.extend_from_slice(&ct[second_at + 4 + second_len..]);
        assert!(decrypt_bytes(&k, &swapped).is_err(), "chunks swapped");
        let mut dup = Vec::new();
        dup.extend_from_slice(&ct[..at]);
        dup.extend_from_slice(first);
        dup.extend_from_slice(first);
        dup.extend_from_slice(&ct[second_at + 4 + second_len..]);
        assert!(decrypt_bytes(&k, &dup).is_err(), "chunk repeated");
    }

    #[test]
    fn metadata_limits_and_folder_id_survive() {
        let k = key(1);
        let mut m = meta("inside.txt");
        m.mime = "text/plain".into();
        let wraps = [wrap("folder", "folder-1"), wrap("smime", "me@example.test")];
        let ct = encrypt_bytes(&k, b"x", &m, &wraps, Some("folder-1")).unwrap();
        let env = read_envelope(&ct).unwrap();
        assert_eq!(env.preamble.folder_key_id.as_deref(), Some("folder-1"));
        assert_eq!(find_wrap(&env, "folder", "folder-1").unwrap().id, "folder-1");
        assert!(find_wrap(&env, "pgp", "nobody").is_none());
        let (got, pt) = decrypt_bytes(&k, &ct).unwrap();
        assert_eq!(got.name, "inside.txt");
        assert_eq!(pt.as_slice(), b"x");
        let bad = FileMeta { name: String::new(), ..m.clone() };
        assert!(encrypt_bytes(&k, b"x", &bad, &wraps, None).is_err());
        let too_many: Vec<Wrap> = (0..WRAPS_MAX + 1).map(|i| wrap("smime", &format!("{i}"))).collect();
        assert!(encrypt_bytes(&k, b"x", &m, &too_many, None).is_err());
    }

    #[test]
    fn nonce_increment_does_not_reuse_the_base() {
        let base = [0u8; 12];
        assert_eq!(chunk_nonce(&base, 0), base);
        let n1 = chunk_nonce(&base, 1);
        let n2 = chunk_nonce(&base, 2);
        assert_ne!(n1, base);
        assert_ne!(n2, n1);
        assert_eq!(&n2[8..12], &2u32.to_le_bytes());
        assert_eq!(&n2[..8], &base[..8], "the random 64-bit part is kept");
    }
}
