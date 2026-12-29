# S/MIME read-only decrypt — Stage 2b-2 (finish)

Completes the read-only decrypt feature: decrypted inner attachments are now
real (save/download/open/preview fetch the decrypted bytes), `cid:` images in
decrypted HTML bodies are resolved from the decrypted inner parts, and the
text-only reader path decrypts too. The graceful fallback is unchanged: no key
or any failure still leaves the raw "no text, smime.p7m attachment" state.

## What changed

### `src/smime.rs`
- `decode_inner` now keeps the decoded bytes of every non-body part. A new
  `Attachment { name, mime, data }` (mirror of `tnef::Attachment`) replaces the
  display-only `Vec<Value>`; the display list (`_smimeAttachments`) is rebuilt
  from it in `apply`, carrying the same `smime:{parent,index}` marker.
- `cid:`-referenced inline images (a part with a `Content-ID` and no filename)
  are split out into an `inline` list instead of being listed as attachments.
  `resolve_inline_cids` rewrites the decrypted HTML's `cid:` refs to `data:` URIs
  (mirroring `inline_cid_images`; octet-stream images are sniffed with
  `compose::raster_mime`), so inline pictures render without a round trip.
- New `fetch(c, a)` + `Batch` (mirror of `tnef::Batch`): a listed `smime`
  attachment re-downloads its parent blob (capped at `MAX_P7M_BYTES`),
  `decrypt_stored` + re-parses once per message however many of its files are
  asked for, and returns the decoded bytes.

### `src/tnef.rs`
- `Batch` now holds a `smime` sub-batch and `fetch` routes `smime`-marked
  entries to it, so every existing call site (`tnef::fetch`, download-all,
  open, preview, save-to-files) handles decrypted inner attachments with no
  further change.

### `src/reader.rs`
- `carry_blob` treats `smime`-marked attachments like `tnef` ones (decoded from
  the parent and uploaded) for "Save to Files".

### `src/ui/window/files_preview.rs`
- `att_preview_kind` / `load_att_preview` treat `smime`-marked attachments like
  `tnef` ones, so they preview in-app with the correct filename and MIME type.

### `src/msgload.rs`
- `fetch_plain` (the text-only reader) runs `smime::expand_message` on a freshly
  fetched body, so plain-text reading of encrypted messages also decrypts. The
  cached copy is already decrypted by `fetch_in`.

## Build / test results

- `cargo check --no-default-features --tests` — **passes** (3 pre-existing
  warnings in other files; none in the touched files).
- `CARGO_PROFILE_TEST_DEBUG=0 cargo test --no-default-features -j 1 smime` —
  **20/20 pass** (18 prior + `decode_inner_resolves_inline_cid_images` and
  `a_batch_decrypts_each_message_once`).
- `... tnef` — **17/17 pass**; `... msgload` — **15/15 pass**;
  `... files_preview` — **3/3 pass**; `reader::tests::blob_copy` — **1/1 pass**.

## Left for the coordinator

- Real macOS (nanoT) build + manual smoke test: decrypt a message with an inline
  image and a binary attachment, confirm the image renders, the attachment
  opens/saves with the right name + MIME, and the plain-text reader decrypts.
  Everything here is cross-platform (reuses `tnef::Batch`, `download_capped`,
  `rte::html` cid helpers); no macOS-only calls were added.
