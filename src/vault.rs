use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use chrono::{DateTime, Duration, Local, SecondsFormat, Utc};
use rand::RngCore;
use rand::rngs::OsRng;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use uuid::Uuid;

/// Windows Credential Manager target name for the 256-bit vault master key.
pub const CRED_TARGET: &str = "RustyClips/MasterKey";

const MAX_SEARCH_TEXT_BYTES: usize = 256 * 1024;
const PAYLOAD_MAGIC: &[u8; 5] = b"RCVP1";

/// Load the 32-byte master key from Windows Credential Manager, or create and store one if missing.
pub fn load_or_create_master_key() -> Result<[u8; 32], String> {
    #[cfg(target_os = "windows")]
    {
        use windows::Win32::Foundation::ERROR_NOT_FOUND;
        use windows::Win32::Security::Credentials::{
            CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredFree, CredReadW,
            CredWriteW,
        };
        use windows::core::{HRESULT, PCWSTR, PWSTR};

        struct CredGuard(*mut CREDENTIALW);
        impl Drop for CredGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    // SAFETY: `self.0` was allocated by `CredReadW` and has not yet been freed.
                    unsafe { CredFree(self.0.cast()) };
                }
            }
        }

        let mut target_wide: Vec<u16> = CRED_TARGET.encode_utf16().chain(Some(0)).collect();
        let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();

        // SAFETY: `target_wide` is a valid null-terminated UTF-16 string and `cred_ptr` is an aligned out-pointer.
        let read_res = unsafe {
            CredReadW(
                PCWSTR::from_raw(target_wide.as_ptr()),
                CRED_TYPE_GENERIC,
                0,
                &mut cred_ptr,
            )
        };

        match read_res {
            Ok(()) => {
                if cred_ptr.is_null() {
                    return Err("CredReadW returned a null credential pointer".to_string());
                }
                let _guard = CredGuard(cred_ptr);
                // SAFETY: `cred_ptr` is non-null and initialized by `CredReadW` for the lifetime of `_guard`.
                let cred = unsafe { &*cred_ptr };
                if cred.CredentialBlobSize == 32 && !cred.CredentialBlob.is_null() {
                    // SAFETY: `CredentialBlob` is valid for `CredentialBlobSize` (32) bytes while `_guard` is alive.
                    let blob = unsafe { std::slice::from_raw_parts(cred.CredentialBlob, 32) };
                    let mut key = [0u8; 32];
                    key.copy_from_slice(blob);
                    return Ok(key);
                }
                return Err(format!(
                    "Credential '{CRED_TARGET}' has invalid key size {} (expected 32)",
                    cred.CredentialBlobSize
                ));
            }
            Err(err) => {
                let not_found = HRESULT::from_win32(ERROR_NOT_FOUND.0);
                if err.code() != not_found {
                    return Err(format!("CredReadW failed: {err}"));
                }
            }
        }

        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);

        let mut user_wide: Vec<u16> = "rusty-clips".encode_utf16().chain(Some(0)).collect();
        let mut comment_wide: Vec<u16> = "Rusty Clips AES-256-GCM Vault Master Key"
            .encode_utf16()
            .chain(Some(0))
            .collect();

        let cred = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: PWSTR::from_raw(target_wide.as_mut_ptr()),
            Comment: PWSTR::from_raw(comment_wide.as_mut_ptr()),
            CredentialBlobSize: 32,
            CredentialBlob: key.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            UserName: PWSTR::from_raw(user_wide.as_mut_ptr()),
            ..Default::default()
        };

        // SAFETY: All pointers in `cred` point to live buffers in this stack frame for the duration of `CredWriteW`.
        unsafe { CredWriteW(&cred, 0) }.map_err(|e| format!("CredWriteW failed: {e}"))?;
        Ok(key)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        Ok(key)
    }
}

/// Encrypt `plaintext` using AES-256-GCM with a fresh random 96-bit `OsRng` nonce.
pub fn encrypt_bytes(key: &[u8; 32], plaintext: &[u8]) -> Result<(Vec<u8>, [u8; 12]), String> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("AES-256-GCM initialization failed: {e}"))?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| format!("AES-256-GCM encryption failed: {e}"))?;
    Ok((ciphertext, nonce_bytes))
}

/// Decrypt `ciphertext` using AES-256-GCM with the provided 256-bit key and 96-bit nonce.
pub fn decrypt_bytes(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("AES-256-GCM initialization failed: {e}"))?;
    let nonce = Nonce::from_slice(nonce);
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| "AES-256-GCM decryption failed: wrong key or corrupted ciphertext".to_string())
}

/// Compute lowercase hex-encoded SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Compute lowercase hex-encoded RFC 2104 HMAC-SHA256 keyed by `key`.
pub fn hmac_sha256_hex(key: &[u8; 32], bytes: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for (i, &k) in key.iter().enumerate() {
        ipad[i] ^= k;
        opad[i] ^= k;
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(bytes);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    hex::encode(outer.finalize())
}

/// Semantic kind detected for a clipboard item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipKind {
    Text,
    Url,
    Color,
    Json,
    Code,
    Email,
    Phone,
    Path,
    Image,
    Files,
}

impl ClipKind {
    fn as_str(self) -> &'static str {
        match self {
            ClipKind::Text => "text",
            ClipKind::Url => "url",
            ClipKind::Color => "color",
            ClipKind::Json => "json",
            ClipKind::Code => "code",
            ClipKind::Email => "email",
            ClipKind::Phone => "phone",
            ClipKind::Path => "path",
            ClipKind::Image => "image",
            ClipKind::Files => "files",
        }
    }

    fn from_db(s: &str) -> Result<Self, String> {
        match s {
            "text" => Ok(ClipKind::Text),
            "url" => Ok(ClipKind::Url),
            "color" => Ok(ClipKind::Color),
            "json" => Ok(ClipKind::Json),
            "code" => Ok(ClipKind::Code),
            "email" => Ok(ClipKind::Email),
            "phone" => Ok(ClipKind::Phone),
            "path" => Ok(ClipKind::Path),
            "image" => Ok(ClipKind::Image),
            "files" => Ok(ClipKind::Files),
            other => Err(format!("unknown clip kind in vault: {other}")),
        }
    }
}

/// Rich metadata extracted for an individual file in a `CF_HDROP` clip.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct FilePreviewInfo {
    pub path: String,
    pub name: String,
    pub ext: String,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub pdf_pages: Option<u32>,
    pub text_excerpt: Option<String>,
}

/// Lightweight clipboard item summary exposed to list views and APIs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipSummary {
    pub id: i64,
    pub kind: ClipKind,
    pub preview: String,
    pub byte_size: usize,
    pub char_count: usize,
    pub line_count: usize,
    pub sha256: String,
    pub source_app: String,
    pub source_title: String,
    pub pinned: bool,
    pub tags: Vec<String>,
    pub has_html: bool,
    pub has_rtf: bool,
    pub has_image: bool,
    #[serde(default)]
    pub has_thumbnail: bool,
    pub image_width: Option<u32>,
    pub image_height: Option<u32>,
    pub file_count: usize,
    pub color_hex: Option<String>,
    pub domain: Option<String>,
    #[serde(default)]
    pub link_title: Option<String>,
    #[serde(default)]
    pub link_description: Option<String>,
    #[serde(default)]
    pub link_site: Option<String>,
    #[serde(default)]
    pub file_ext: Option<String>,
    #[serde(default)]
    pub file_bytes: Option<u64>,
    #[serde(default)]
    pub pdf_pages: Option<u32>,
    #[serde(default)]
    pub file_excerpt: Option<String>,
    pub copy_count: i64,
    pub created_at: String,
    pub updated_at: String,
}

/// Full decrypted clipboard payload (multi-format representation).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ClipPayload {
    pub text: Option<String>,
    pub html: Option<String>,
    pub rtf: Option<String>,
    pub image_png: Option<Vec<u8>>,
    pub thumbnail_png: Option<Vec<u8>>,
    pub files: Vec<String>,
    pub link_title: Option<String>,
    pub link_description: Option<String>,
    pub link_site: Option<String>,
    pub file_meta: Vec<FilePreviewInfo>,
}

/// Detailed clipboard record combining summary metadata and decrypted textual/file formats.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipItemDetail {
    #[serde(flatten)]
    pub summary: ClipSummary,
    pub text: Option<String>,
    pub html: Option<String>,
    pub rtf: Option<String>,
    pub files: Vec<String>,
    #[serde(default)]
    pub file_meta: Vec<FilePreviewInfo>,
}

/// Input payload passed when capturing a new clipboard item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewClipInput {
    pub kind: ClipKind,
    pub sha256: String,
    pub preview: String,
    pub payload: ClipPayload,
    pub source_app: String,
    pub source_title: String,
    pub image_width: Option<u32>,
    pub image_height: Option<u32>,
    pub color_hex: Option<String>,
    pub domain: Option<String>,
}

/// Query parameters for searching and filtering clipboard history.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClipQuery {
    pub search: Option<String>,
    pub filter: Option<String>,
    pub source_app: Option<String>,
    pub tag: Option<String>,
    pub limit: usize,
    pub offset: usize,
}

/// Reusable snippet template stored encrypted in the vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snippet {
    pub id: i64,
    pub title: String,
    pub category: String,
    pub shortcut: String,
    pub body: String,
    pub use_count: i64,
    pub created_at: String,
    pub updated_at: String,
}

/// Diagnostic and security telemetry reported to the Vault Inspector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStats {
    pub total_items: usize,
    pub pinned_items: usize,
    pub snippet_count: usize,
    pub image_count: usize,
    pub total_bytes: usize,
    pub db_file_bytes: u64,
    pub encryption_algo: String,
    pub key_storage: String,
    pub key_fingerprint: String,
    pub source_apps: Vec<(String, usize)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
struct ClipMeta {
    preview: String,
    source_app: String,
    source_title: String,
    tags: Vec<String>,
    color_hex: Option<String>,
    domain: Option<String>,
    link_title: Option<String>,
    link_description: Option<String>,
    link_site: Option<String>,
    file_ext: Option<String>,
    file_bytes: Option<u64>,
    pdf_pages: Option<u32>,
    file_excerpt: Option<String>,
    search_text: String,
}

impl ClipMeta {
    fn from_summary(summary: &ClipSummary, search_text: String) -> Self {
        Self {
            preview: summary.preview.clone(),
            source_app: summary.source_app.clone(),
            source_title: summary.source_title.clone(),
            tags: summary.tags.clone(),
            color_hex: summary.color_hex.clone(),
            domain: summary.domain.clone(),
            link_title: summary.link_title.clone(),
            link_description: summary.link_description.clone(),
            link_site: summary.link_site.clone(),
            file_ext: summary.file_ext.clone(),
            file_bytes: summary.file_bytes,
            pdf_pages: summary.pdf_pages,
            file_excerpt: summary.file_excerpt.clone(),
            search_text,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnippetSecret {
    title: String,
    category: String,
    shortcut: String,
    body: String,
}

#[derive(Debug, Clone)]
struct IndexedClip {
    summary: ClipSummary,
    has_thumbnail: bool,
    search_text: String,
    search_blob_lower: String,
}

impl IndexedClip {
    fn new(summary: ClipSummary, has_thumbnail: bool, search_text: String) -> Self {
        let search_blob_lower = build_search_blob_lower(&summary, &search_text);
        Self {
            summary,
            has_thumbnail,
            search_text,
            search_blob_lower,
        }
    }

    fn refresh_search_blob(&mut self) {
        self.search_blob_lower = build_search_blob_lower(&self.summary, &self.search_text);
    }
}

struct VaultInner {
    conn: Connection,
    master_key: [u8; 32],
    items: HashMap<i64, IndexedClip>,
    ordered_ids: Vec<i64>,
    snippets: HashMap<i64, Snippet>,
}

/// Thread-safe, AES-256-GCM encrypted SQLite clipboard and snippet vault with an in-memory search index.
pub struct Vault {
    inner: Mutex<VaultInner>,
}

impl Vault {
    /// Open or initialize a persistent encrypted vault at `path`.
    pub fn open(path: &Path, master_key: [u8; 32]) -> Result<Self, String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create vault directory: {e}"))?;
        }
        let conn =
            Connection::open(path).map_err(|e| format!("failed to open SQLite vault: {e}"))?;
        Self::from_connection(conn, master_key, true)
    }

    /// Open an isolated in-memory encrypted vault (primarily for unit tests).
    #[allow(dead_code)]
    pub fn open_in_memory(master_key: [u8; 32]) -> Result<Self, String> {
        let conn = Connection::open_in_memory()
            .map_err(|e| format!("failed to open in-memory SQLite vault: {e}"))?;
        Self::from_connection(conn, master_key, false)
    }

    fn from_connection(
        conn: Connection,
        master_key: [u8; 32],
        enable_wal: bool,
    ) -> Result<Self, String> {
        let _ = conn.execute_batch("PRAGMA secure_delete = ON;");
        if enable_wal {
            let _ = conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;");
        }
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS clips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                byte_size INTEGER NOT NULL,
                char_count INTEGER NOT NULL,
                line_count INTEGER NOT NULL,
                pinned INTEGER NOT NULL DEFAULT 0,
                has_html INTEGER NOT NULL DEFAULT 0,
                has_rtf INTEGER NOT NULL DEFAULT 0,
                has_image INTEGER NOT NULL DEFAULT 0,
                has_thumbnail INTEGER NOT NULL DEFAULT 0,
                image_width INTEGER,
                image_height INTEGER,
                file_count INTEGER NOT NULL DEFAULT 0,
                copy_count INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                meta_nonce BLOB NOT NULL,
                meta_ct BLOB NOT NULL,
                payload_nonce BLOB NOT NULL,
                payload_ct BLOB NOT NULL,
                thumb_nonce BLOB,
                thumb_ct BLOB
            );
            CREATE INDEX IF NOT EXISTS idx_clips_sha256 ON clips(sha256);
            CREATE INDEX IF NOT EXISTS idx_clips_order ON clips(pinned DESC, updated_at DESC, id DESC);
            CREATE TABLE IF NOT EXISTS snippets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                use_count INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                data_nonce BLOB NOT NULL,
                data_ct BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS app_state_enc (
                k TEXT PRIMARY KEY,
                nonce BLOB NOT NULL,
                ct BLOB NOT NULL
            );
            ",
        )
        .map_err(|e| format!("failed to initialize vault schema: {e}"))?;

        let mut items = HashMap::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT id, kind, sha256, byte_size, char_count, line_count, pinned,
                            has_html, has_rtf, has_image, has_thumbnail, image_width, image_height,
                            file_count, copy_count, created_at, updated_at, meta_nonce, meta_ct
                     FROM clips",
                )
                .map_err(|e| format!("failed to prepare clip index query: {e}"))?;

            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)? != 0,
                        row.get::<_, i64>(7)? != 0,
                        row.get::<_, i64>(8)? != 0,
                        row.get::<_, i64>(9)? != 0,
                        row.get::<_, i64>(10)? != 0,
                        row.get::<_, Option<i64>>(11)?,
                        row.get::<_, Option<i64>>(12)?,
                        row.get::<_, i64>(13)?,
                        row.get::<_, i64>(14)?,
                        row.get::<_, String>(15)?,
                        row.get::<_, String>(16)?,
                        row.get::<_, Vec<u8>>(17)?,
                        row.get::<_, Vec<u8>>(18)?,
                    ))
                })
                .map_err(|e| format!("failed to load clip index: {e}"))?;

            for row in rows {
                let (
                    id,
                    kind_str,
                    sha256,
                    byte_size,
                    char_count,
                    line_count,
                    pinned,
                    has_html,
                    has_rtf,
                    has_image,
                    has_thumbnail,
                    image_width,
                    image_height,
                    file_count,
                    copy_count,
                    created_at,
                    updated_at,
                    meta_nonce,
                    meta_ct,
                ) = row.map_err(|e| format!("failed to read clip row: {e}"))?;

                let nonce = nonce_from_slice(&meta_nonce)?;
                let meta_plain = decrypt_bytes(&master_key, &nonce, &meta_ct)?;
                let meta: ClipMeta = serde_json::from_slice(&meta_plain)
                    .map_err(|e| format!("failed to decode clip metadata: {e}"))?;

                let summary = ClipSummary {
                    id,
                    kind: ClipKind::from_db(&kind_str)?,
                    preview: meta.preview,
                    byte_size: byte_size.max(0) as usize,
                    char_count: char_count.max(0) as usize,
                    line_count: line_count.max(0) as usize,
                    sha256,
                    source_app: meta.source_app,
                    source_title: meta.source_title,
                    pinned,
                    tags: meta.tags,
                    has_html,
                    has_rtf,
                    has_image,
                    has_thumbnail,
                    image_width: image_width.and_then(|v| u32::try_from(v).ok()),
                    image_height: image_height.and_then(|v| u32::try_from(v).ok()),
                    file_count: file_count.max(0) as usize,
                    color_hex: meta.color_hex,
                    domain: meta.domain,
                    link_title: meta.link_title,
                    link_description: meta.link_description,
                    link_site: meta.link_site,
                    file_ext: meta.file_ext,
                    file_bytes: meta.file_bytes,
                    pdf_pages: meta.pdf_pages,
                    file_excerpt: meta.file_excerpt,
                    copy_count,
                    created_at,
                    updated_at,
                };
                items.insert(id, IndexedClip::new(summary, has_thumbnail, meta.search_text));
            }
        }

        let mut snippets = HashMap::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT id, use_count, created_at, updated_at, data_nonce, data_ct FROM snippets",
                )
                .map_err(|e| format!("failed to prepare snippet query: {e}"))?;

            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Vec<u8>>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                    ))
                })
                .map_err(|e| format!("failed to load snippets: {e}"))?;

            for row in rows {
                let (id, use_count, created_at, updated_at, data_nonce, data_ct) =
                    row.map_err(|e| format!("failed to read snippet row: {e}"))?;
                let nonce = nonce_from_slice(&data_nonce)?;
                let plain = decrypt_bytes(&master_key, &nonce, &data_ct)?;
                let secret: SnippetSecret = serde_json::from_slice(&plain)
                    .map_err(|e| format!("failed to decode snippet secret: {e}"))?;
                snippets.insert(
                    id,
                    Snippet {
                        id,
                        title: secret.title,
                        category: secret.category,
                        shortcut: secret.shortcut,
                        body: secret.body,
                        use_count,
                        created_at,
                        updated_at,
                    },
                );
            }
        }

        let mut inner = VaultInner {
            conn,
            master_key,
            items,
            ordered_ids: Vec::new(),
            snippets,
        };
        inner.rebuild_order();

        Ok(Self {
            inner: Mutex::new(inner),
        })
    }

    fn lock_inner(&self) -> Result<MutexGuard<'_, VaultInner>, String> {
        self.inner
            .lock()
            .map_err(|_| "vault mutex poisoned".to_string())
    }

    /// Insert a new clip or bump an existing duplicate matching `sha256`.
    ///
    /// Returns `(summary, is_new)` where `is_new` is `true` for a newly inserted item
    /// and `false` if an existing duplicate was bumped (preserving `pinned` and `tags`).
    /// Oldest unpinned items are pruned when total count exceeds `max_items`.
    pub fn insert_or_bump(
        &self,
        input: NewClipInput,
        max_items: usize,
    ) -> Result<(ClipSummary, bool), String> {
        self.insert_or_bump_inner(input, max_items, false)
    }

    fn insert_or_bump_inner(
        &self,
        input: NewClipInput,
        max_items: usize,
        already_keyed: bool,
    ) -> Result<(ClipSummary, bool), String> {
        let mut inner = self.lock_inner()?;
        let now = now_utc_iso();

        let raw_sha = if input.sha256.trim().is_empty() {
            fallback_payload_sha256(&input.payload)
        } else {
            input.sha256
        };
        let effective_sha = if already_keyed && !raw_sha.is_empty() {
            raw_sha.clone()
        } else {
            hmac_sha256_hex(&inner.master_key, raw_sha.as_bytes())
        };

        if let Some(existing_id) = inner
            .ordered_ids
            .iter()
            .copied()
            .find(|id| {
                inner
                    .items
                    .get(id)
                    .is_some_and(|c| c.summary.sha256 == effective_sha || c.summary.sha256 == raw_sha)
            })
        {
            let mut updated_entry = inner
                .items
                .get(&existing_id)
                .ok_or_else(|| "indexed clip disappeared".to_string())?
                .clone();

            updated_entry.summary.updated_at = now.clone();
            updated_entry.summary.copy_count += 1;

            let next_app = input.source_app.trim();
            if !next_app.is_empty() {
                updated_entry.summary.source_app = next_app.to_string();
            }
            let next_title = input.source_title.trim();
            if !next_title.is_empty() {
                updated_entry.summary.source_title = next_title.to_string();
            }

            let meta = ClipMeta::from_summary(&updated_entry.summary, updated_entry.search_text.clone());
            let meta_json = serde_json::to_vec(&meta)
                .map_err(|e| format!("failed to serialize clip metadata: {e}"))?;
            let (meta_ct, meta_nonce) = encrypt_bytes(&inner.master_key, &meta_json)?;

            inner
                .conn
                .execute(
                    "UPDATE clips
                     SET updated_at = ?1, copy_count = ?2, meta_nonce = ?3, meta_ct = ?4
                     WHERE id = ?5",
                    params![
                        updated_entry.summary.updated_at,
                        updated_entry.summary.copy_count,
                        meta_nonce.as_slice(),
                        meta_ct,
                        existing_id
                    ],
                )
                .map_err(|e| format!("failed to bump clip in SQLite: {e}"))?;

            updated_entry.refresh_search_blob();
            let summary = updated_entry.summary.clone();
            inner.items.insert(existing_id, updated_entry);
            inner.rebuild_order();
            return Ok((summary, false));
        }

        let payload = input.payload;
        let has_html = payload.html.as_deref().is_some_and(|s| !s.is_empty());
        let has_rtf = payload.rtf.as_deref().is_some_and(|s| !s.is_empty());
        let has_image = payload.image_png.as_ref().is_some_and(|b| !b.is_empty());
        let has_thumbnail = payload
            .thumbnail_png
            .as_ref()
            .is_some_and(|b| !b.is_empty());
        let file_count = payload.files.len();

        let byte_size = compute_payload_byte_size(&payload);
        let char_count = payload
            .text
            .as_deref()
            .map_or(0, |s| s.chars().count());
        let line_count = payload.text.as_deref().map_or(0, count_lines);

        let search_text = build_search_text(
            payload.text.as_deref(),
            &payload.files,
            payload.link_title.as_deref(),
            payload.link_description.as_deref(),
            &payload.file_meta,
        );
        let source_app = input.source_app.trim().to_string();
        let source_title = input.source_title.trim().to_string();
        let first_file = payload.file_meta.first();
        let file_ext = first_file
            .map(|f| {
                if f.is_dir {
                    "FOLDER".to_string()
                } else {
                    f.ext.clone()
                }
            })
            .filter(|s| !s.is_empty());
        let file_bytes = if payload.file_meta.is_empty() {
            None
        } else {
            Some(payload.file_meta.iter().map(|f| f.size_bytes).sum())
        };
        let pdf_pages = payload.file_meta.iter().find_map(|f| f.pdf_pages);
        let file_excerpt = payload
            .file_meta
            .iter()
            .find_map(|f| f.text_excerpt.clone());

        let meta = ClipMeta {
            preview: input.preview.clone(),
            source_app: source_app.clone(),
            source_title: source_title.clone(),
            tags: Vec::new(),
            color_hex: input.color_hex.clone(),
            domain: input.domain.clone(),
            link_title: payload.link_title.clone(),
            link_description: payload.link_description.clone(),
            link_site: payload.link_site.clone(),
            file_ext: file_ext.clone(),
            file_bytes,
            pdf_pages,
            file_excerpt: file_excerpt.clone(),
            search_text: search_text.clone(),
        };
        let meta_json = serde_json::to_vec(&meta)
            .map_err(|e| format!("failed to serialize clip metadata: {e}"))?;
        let (meta_ct, meta_nonce) = encrypt_bytes(&inner.master_key, &meta_json)?;

        let payload_encoded = encode_payload(&payload)?;
        let (payload_ct, payload_nonce) = encrypt_bytes(&inner.master_key, &payload_encoded)?;

        let encrypted_thumb = match payload.thumbnail_png.as_deref().filter(|b| !b.is_empty()) {
            Some(thumb_bytes) => {
                let (ct, nonce) = encrypt_bytes(&inner.master_key, thumb_bytes)?;
                Some((nonce, ct))
            }
            None => None,
        };

        let tx = inner
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("failed to start vault transaction: {e}"))?;

        tx.execute(
            "INSERT INTO clips (
                kind, sha256, byte_size, char_count, line_count, pinned,
                has_html, has_rtf, has_image, has_thumbnail, image_width, image_height,
                file_count, copy_count, created_at, updated_at,
                meta_nonce, meta_ct, payload_nonce, payload_ct, thumb_nonce, thumb_ct
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, 0,
                ?6, ?7, ?8, ?9, ?10, ?11,
                ?12, 1, ?13, ?14,
                ?15, ?16, ?17, ?18, ?19, ?20
            )",
            params![
                input.kind.as_str(),
                effective_sha,
                byte_size as i64,
                char_count as i64,
                line_count as i64,
                i64::from(has_html),
                i64::from(has_rtf),
                i64::from(has_image),
                i64::from(has_thumbnail),
                input.image_width.map(i64::from),
                input.image_height.map(i64::from),
                file_count as i64,
                now,
                now,
                meta_nonce.as_slice(),
                meta_ct,
                payload_nonce.as_slice(),
                payload_ct,
                encrypted_thumb.as_ref().map(|(n, _)| n.as_slice()),
                encrypted_thumb.as_ref().map(|(_, ct)| ct.as_slice()),
            ],
        )
        .map_err(|e| format!("failed to insert encrypted clip: {e}"))?;

        let new_id = tx.last_insert_rowid();

        let summary = ClipSummary {
            id: new_id,
            kind: input.kind,
            preview: input.preview,
            byte_size,
            char_count,
            line_count,
            sha256: effective_sha,
            source_app,
            source_title,
            pinned: false,
            tags: Vec::new(),
            has_html,
            has_rtf,
            has_image,
            has_thumbnail,
            image_width: input.image_width,
            image_height: input.image_height,
            file_count,
            color_hex: input.color_hex,
            domain: input.domain,
            link_title: payload.link_title,
            link_description: payload.link_description,
            link_site: payload.link_site,
            file_ext,
            file_bytes,
            pdf_pages,
            file_excerpt,
            copy_count: 1,
            created_at: now.clone(),
            updated_at: now,
        };

        let new_total = inner.items.len() + 1;
        let pruned_ids = if new_total > max_items {
            let excess = new_total - max_items;
            let mut candidates: Vec<(&i64, &IndexedClip)> = inner
                .items
                .iter()
                .filter(|(_, item)| !item.summary.pinned)
                .collect();
            candidates.sort_by(|(id_a, a), (id_b, b)| {
                a.summary
                    .updated_at
                    .cmp(&b.summary.updated_at)
                    .then_with(|| id_a.cmp(id_b))
            });
            let to_delete: Vec<i64> = candidates
                .into_iter()
                .take(excess)
                .map(|(id, _)| *id)
                .collect();
            for del_id in &to_delete {
                tx.execute("DELETE FROM clips WHERE id = ?1", params![del_id])
                    .map_err(|e| format!("failed to prune old clip {del_id}: {e}"))?;
            }
            to_delete
        } else {
            Vec::new()
        };

        tx.commit()
            .map_err(|e| format!("failed to commit clip insertion: {e}"))?;

        for del_id in pruned_ids {
            inner.items.remove(&del_id);
        }

        // Handle edge case where `max_items == 0` and only unpinned item is the newly inserted one.
        if max_items == 0 && inner.items.is_empty() {
            inner
                .conn
                .execute("DELETE FROM clips WHERE id = ?1", params![new_id])
                .map_err(|e| format!("failed to prune unpinned clip under max_items=0: {e}"))?;
            inner.rebuild_order();
            return Ok((summary, true));
        }

        inner
            .items
            .insert(new_id, IndexedClip::new(summary.clone(), has_thumbnail, search_text));
        inner.rebuild_order();

        Ok((summary, true))
    }

    /// List matching clipboard summaries ordered by `pinned DESC, updated_at DESC, id DESC`.
    pub fn list_clips(&self, q: &ClipQuery) -> Result<Vec<ClipSummary>, String> {
        let inner = self.lock_inner()?;

        let filter_norm = q
            .filter
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let source_app_norm = q
            .source_app
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let tag_norm = q
            .tag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let search_norm = q
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);
        let search_tokens: Vec<&str> = search_norm
            .as_deref()
            .map(|s| s.split_whitespace().collect())
            .unwrap_or_default();

        let limit = if q.limit == 0 { usize::MAX } else { q.limit };

        let mut results = Vec::new();
        let mut matched_idx = 0usize;

        for &id in &inner.ordered_ids {
            let Some(entry) = inner.items.get(&id) else {
                continue;
            };

            if let Some(ref f) = filter_norm
                && !matches_filter(&entry.summary, f)
            {
                continue;
            }
            if let Some(ref app) = source_app_norm
                && entry.summary.source_app.to_ascii_lowercase() != *app
            {
                continue;
            }
            if let Some(ref tag) = tag_norm
                && !entry
                    .summary
                    .tags
                    .iter()
                    .any(|t| t.to_ascii_lowercase() == *tag)
            {
                continue;
            }
            if let Some(ref full_q) = search_norm {
                let matches = if search_tokens.len() <= 1 {
                    entry.search_blob_lower.contains(full_q.as_str())
                } else {
                    entry.search_blob_lower.contains(full_q.as_str())
                        || search_tokens
                            .iter()
                            .all(|tok| entry.search_blob_lower.contains(tok))
                };
                if !matches {
                    continue;
                }
            }

            if matched_idx >= q.offset {
                results.push(entry.summary.clone());
                if results.len() >= limit {
                    break;
                }
            }
            matched_idx += 1;
        }

        Ok(results)
    }

    /// Return the summary for clip `id`, or `None` if absent.
    pub fn get_clip_summary(&self, id: i64) -> Result<Option<ClipSummary>, String> {
        let inner = self.lock_inner()?;
        Ok(inner.items.get(&id).map(|item| item.summary.clone()))
    }

    /// Decrypt and return full textual/file detail for clip `id`.
    pub fn get_clip_detail(&self, id: i64) -> Result<Option<ClipItemDetail>, String> {
        let inner = self.lock_inner()?;
        let Some(indexed) = inner.items.get(&id) else {
            return Ok(None);
        };
        let payload = inner.load_payload_only(id)?;
        let Some(payload) = payload else {
            return Ok(None);
        };

        Ok(Some(ClipItemDetail {
            summary: indexed.summary.clone(),
            text: payload.text,
            html: payload.html,
            rtf: payload.rtf,
            files: payload.files,
            file_meta: payload.file_meta,
        }))
    }

    /// Decrypt and return the complete multi-format payload (including image & thumbnail bytes) for clip `id`.
    pub fn get_clip_payload(&self, id: i64) -> Result<Option<ClipPayload>, String> {
        let inner = self.lock_inner()?;
        let row: Option<(Vec<u8>, Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>)> = inner
            .conn
            .query_row(
                "SELECT payload_nonce, payload_ct, thumb_nonce, thumb_ct FROM clips WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| format!("failed to query clip payload: {e}"))?;

        let Some((p_nonce, p_ct, t_nonce, t_ct)) = row else {
            return Ok(None);
        };

        let nonce = nonce_from_slice(&p_nonce)?;
        let plain = decrypt_bytes(&inner.master_key, &nonce, &p_ct)?;
        let mut payload = decode_payload(&plain)?;

        if let (Some(tn), Some(tc)) = (t_nonce, t_ct) {
            let tn_arr = nonce_from_slice(&tn)?;
            payload.thumbnail_png = Some(decrypt_bytes(&inner.master_key, &tn_arr, &tc)?);
        }

        Ok(Some(payload))
    }

    /// Decrypt and return only the lightweight PNG thumbnail for clip `id`.
    pub fn get_clip_thumbnail(&self, id: i64) -> Result<Option<Vec<u8>>, String> {
        let inner = self.lock_inner()?;
        let row: Option<(Option<Vec<u8>>, Option<Vec<u8>>)> = inner
            .conn
            .query_row(
                "SELECT thumb_nonce, thumb_ct FROM clips WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("failed to query clip thumbnail: {e}"))?;

        match row {
            Some((Some(nonce), Some(ct))) => {
                let nonce_arr = nonce_from_slice(&nonce)?;
                Ok(Some(decrypt_bytes(&inner.master_key, &nonce_arr, &ct)?))
            }
            _ => Ok(None),
        }
    }

    /// Decrypt and return only the full PNG image bytes for clip `id`.
    pub fn get_clip_image(&self, id: i64) -> Result<Option<Vec<u8>>, String> {
        let inner = self.lock_inner()?;
        Ok(inner.load_payload_only(id)?.and_then(|p| p.image_png))
    }

    /// Return the text of the most recently updated clip that contains text (for `{{clip}}` macro expansion).
    pub fn latest_text_clip(&self) -> Result<Option<String>, String> {
        let inner = self.lock_inner()?;

        let mut by_recency: Vec<(&i64, &IndexedClip)> = inner.items.iter().collect();
        by_recency.sort_by(|(id_a, a), (id_b, b)| {
            b.summary
                .updated_at
                .cmp(&a.summary.updated_at)
                .then_with(|| id_b.cmp(id_a))
        });

        for (&id, item) in by_recency {
            if matches!(item.summary.kind, ClipKind::Image | ClipKind::Files)
                && item.summary.char_count == 0
            {
                continue;
            }
            if let Some(payload) = inner.load_payload_only(id)?
                && let Some(text) = payload.text
            {
                return Ok(Some(text));
            }
        }
        Ok(None)
    }

    /// Edit the plain text of clip `id`, re-classifying, recomputing metadata, clearing stale HTML/RTF, and re-encrypting.
    pub fn update_clip_text(&self, id: i64, new_text: &str) -> Result<ClipSummary, String> {
        let mut inner = self.lock_inner()?;
        let Some(existing) = inner.items.get(&id).cloned() else {
            return Err(format!("clip {id} not found"));
        };
        let mut payload = inner
            .load_payload_only(id)?
            .ok_or_else(|| format!("clip {id} payload not found"))?;

        payload.text = Some(new_text.to_string());
        payload.html = None;
        payload.rtf = None;

        let (kind, color_hex, domain) =
            if payload.image_png.is_none() && payload.files.is_empty() {
                classify_text(new_text)
            } else {
                (
                    existing.summary.kind,
                    existing.summary.color_hex.clone(),
                    existing.summary.domain.clone(),
                )
            };

        let preview = make_preview(new_text, 160);
        let raw_sha = sha256_hex(new_text.as_bytes());
        let sha256 = hmac_sha256_hex(&inner.master_key, raw_sha.as_bytes());
        let byte_size = compute_payload_byte_size(&payload);
        let char_count = new_text.chars().count();
        let line_count = count_lines(new_text);
        let now = now_utc_iso();
        let search_text = build_search_text(
            payload.text.as_deref(),
            &payload.files,
            payload.link_title.as_deref(),
            payload.link_description.as_deref(),
            &payload.file_meta,
        );

        let mut updated_summary = existing.summary.clone();
        updated_summary.kind = kind;
        updated_summary.preview = preview;
        updated_summary.byte_size = byte_size;
        updated_summary.char_count = char_count;
        updated_summary.line_count = line_count;
        updated_summary.sha256 = sha256.clone();
        updated_summary.has_html = false;
        updated_summary.has_rtf = false;
        updated_summary.color_hex = color_hex.clone();
        updated_summary.domain = domain.clone();
        updated_summary.updated_at = now.clone();

        let meta = ClipMeta::from_summary(&updated_summary, search_text.clone());
        let meta_json = serde_json::to_vec(&meta)
            .map_err(|e| format!("failed to serialize clip metadata: {e}"))?;
        let (meta_ct, meta_nonce) = encrypt_bytes(&inner.master_key, &meta_json)?;

        let payload_encoded = encode_payload(&payload)?;
        let (payload_ct, payload_nonce) = encrypt_bytes(&inner.master_key, &payload_encoded)?;

        inner
            .conn
            .execute(
                "UPDATE clips
                 SET kind = ?1, sha256 = ?2, byte_size = ?3, char_count = ?4, line_count = ?5,
                     has_html = 0, has_rtf = 0, updated_at = ?6,
                     meta_nonce = ?7, meta_ct = ?8, payload_nonce = ?9, payload_ct = ?10
                 WHERE id = ?11",
                params![
                    kind.as_str(),
                    sha256,
                    byte_size as i64,
                    char_count as i64,
                    line_count as i64,
                    now,
                    meta_nonce.as_slice(),
                    meta_ct,
                    payload_nonce.as_slice(),
                    payload_ct,
                    id,
                ],
            )
            .map_err(|e| format!("failed to update clip text: {e}"))?;

        let out = updated_summary.clone();
        inner.items.insert(
            id,
            IndexedClip::new(updated_summary, existing.has_thumbnail, search_text),
        );
        inner.rebuild_order();

        Ok(out)
    }

    /// Pin or unpin clip `id`. Returns `false` if the clip does not exist.
    pub fn set_pinned(&self, id: i64, pinned: bool) -> Result<bool, String> {
        let mut inner = self.lock_inner()?;
        let changed = inner
            .conn
            .execute(
                "UPDATE clips SET pinned = ?1 WHERE id = ?2",
                params![i64::from(pinned), id],
            )
            .map_err(|e| format!("failed to update pinned state: {e}"))?;

        if changed == 0 {
            return Ok(false);
        }
        if let Some(item) = inner.items.get_mut(&id) {
            item.summary.pinned = pinned;
        }
        inner.rebuild_order();
        Ok(true)
    }

    /// Replace the normalized tag list on clip `id` and re-encrypt its metadata.
    pub fn set_tags(&self, id: i64, tags: Vec<String>) -> Result<bool, String> {
        let mut inner = self.lock_inner()?;
        let Some(mut item) = inner.items.get(&id).cloned() else {
            return Ok(false);
        };

        let mut cleaned = Vec::new();
        for raw in tags {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !cleaned
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
            {
                cleaned.push(trimmed.to_string());
            }
        }

        item.summary.tags = cleaned;
        let meta = ClipMeta::from_summary(&item.summary, item.search_text.clone());
        let meta_json = serde_json::to_vec(&meta)
            .map_err(|e| format!("failed to serialize clip metadata: {e}"))?;
        let (meta_ct, meta_nonce) = encrypt_bytes(&inner.master_key, &meta_json)?;

        let changed = inner
            .conn
            .execute(
                "UPDATE clips SET meta_nonce = ?1, meta_ct = ?2 WHERE id = ?3",
                params![meta_nonce.as_slice(), meta_ct, id],
            )
            .map_err(|e| format!("failed to update clip tags: {e}"))?;

        if changed == 0 {
            return Ok(false);
        }

        item.refresh_search_blob();
        inner.items.insert(id, item);
        Ok(true)
    }

    /// Enrich an existing URL clip with fetched link title, description, site name, and optional thumbnail.
    pub fn update_link_preview(
        &self,
        id: i64,
        title: Option<String>,
        description: Option<String>,
        site: Option<String>,
        thumb_png: Option<Vec<u8>>,
    ) -> Result<bool, String> {
        let mut inner = self.lock_inner()?;
        let Some(mut item) = inner.items.get(&id).cloned() else {
            return Ok(false);
        };
        if item.summary.kind != ClipKind::Url {
            return Ok(false);
        }
        let Some(mut payload) = inner.load_payload_only(id)? else {
            return Ok(false);
        };

        if let Some(t) = title.filter(|s| !s.trim().is_empty()) {
            item.summary.link_title = Some(t.clone());
            payload.link_title = Some(t);
        }
        if let Some(d) = description.filter(|s| !s.trim().is_empty()) {
            item.summary.link_description = Some(d.clone());
            payload.link_description = Some(d);
        }
        if let Some(s) = site.filter(|s| !s.trim().is_empty()) {
            item.summary.link_site = Some(s.clone());
            payload.link_site = Some(s);
        }

        let new_thumb = thumb_png.filter(|b| !b.is_empty());
        if new_thumb.is_some() {
            item.summary.has_thumbnail = true;
            item.has_thumbnail = true;
        }

        let search_text = build_search_text(
            payload.text.as_deref(),
            &payload.files,
            payload.link_title.as_deref(),
            payload.link_description.as_deref(),
            &payload.file_meta,
        );
        item.search_text = search_text.clone();
        item.refresh_search_blob();

        let meta = ClipMeta::from_summary(&item.summary, search_text);
        let meta_json = serde_json::to_vec(&meta)
            .map_err(|e| format!("failed to serialize link preview metadata: {e}"))?;
        let (meta_ct, meta_nonce) = encrypt_bytes(&inner.master_key, &meta_json)?;

        let payload_encoded = encode_payload(&payload)?;
        let (payload_ct, payload_nonce) = encrypt_bytes(&inner.master_key, &payload_encoded)?;

        if let Some(ref thumb_bytes) = new_thumb {
            let (t_ct, t_nonce) = encrypt_bytes(&inner.master_key, thumb_bytes)?;
            inner
                .conn
                .execute(
                    "UPDATE clips
                     SET has_thumbnail = 1, meta_nonce = ?1, meta_ct = ?2,
                         payload_nonce = ?3, payload_ct = ?4, thumb_nonce = ?5, thumb_ct = ?6
                     WHERE id = ?7",
                    params![
                        meta_nonce.as_slice(),
                        meta_ct,
                        payload_nonce.as_slice(),
                        payload_ct,
                        t_nonce.as_slice(),
                        t_ct,
                        id,
                    ],
                )
                .map_err(|e| format!("failed to save link preview with thumbnail: {e}"))?;
        } else {
            inner
                .conn
                .execute(
                    "UPDATE clips
                     SET meta_nonce = ?1, meta_ct = ?2, payload_nonce = ?3, payload_ct = ?4
                     WHERE id = ?5",
                    params![
                        meta_nonce.as_slice(),
                        meta_ct,
                        payload_nonce.as_slice(),
                        payload_ct,
                        id,
                    ],
                )
                .map_err(|e| format!("failed to save link preview metadata: {e}"))?;
        }

        inner.items.insert(id, item);
        Ok(true)
    }

    /// Delete a single clip by `id`.
    pub fn delete_clip(&self, id: i64) -> Result<bool, String> {
        let mut inner = self.lock_inner()?;
        let changed = inner
            .conn
            .execute("DELETE FROM clips WHERE id = ?1", params![id])
            .map_err(|e| format!("failed to delete clip {id}: {e}"))?;
        inner.items.remove(&id);
        inner.ordered_ids.retain(|&x| x != id);
        Ok(changed > 0)
    }

    /// Delete all unpinned clips while keeping pinned items intact.
    pub fn clear_unpinned(&self) -> Result<usize, String> {
        let mut inner = self.lock_inner()?;
        let deleted = inner
            .conn
            .execute("DELETE FROM clips WHERE pinned = 0", [])
            .map_err(|e| format!("failed to clear unpinned clips: {e}"))?;
        inner.items.retain(|_, item| item.summary.pinned);
        inner.rebuild_order();
        Ok(deleted)
    }

    /// Delete unpinned clips older than `retention_days` (`0` = keep forever).
    pub fn purge_expired(&self, retention_days: u32) -> Result<usize, String> {
        if retention_days == 0 {
            return Ok(0);
        }
        let mut inner = self.lock_inner()?;
        let cutoff = Utc::now() - Duration::days(i64::from(retention_days));

        let expired_ids: Vec<i64> = inner
            .items
            .iter()
            .filter_map(|(&id, item)| {
                if item.summary.pinned {
                    return None;
                }
                let updated = DateTime::parse_from_rfc3339(&item.summary.updated_at)
                    .ok()?
                    .with_timezone(&Utc);
                (updated < cutoff).then_some(id)
            })
            .collect();

        if expired_ids.is_empty() {
            return Ok(0);
        }

        let tx = inner
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("failed to start retention purge transaction: {e}"))?;
        for &id in &expired_ids {
            tx.execute("DELETE FROM clips WHERE id = ?1", params![id])
                .map_err(|e| format!("failed to purge expired clip {id}: {e}"))?;
        }
        tx.commit()
            .map_err(|e| format!("failed to commit retention purge: {e}"))?;

        for &id in &expired_ids {
            inner.items.remove(&id);
        }
        inner.rebuild_order();
        Ok(expired_ids.len())
    }

    /// List encrypted snippets, optionally filtered case-insensitively by `search`.
    pub fn list_snippets(&self, search: Option<&str>) -> Result<Vec<Snippet>, String> {
        let inner = self.lock_inner()?;
        let needle = search
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);

        let mut list: Vec<Snippet> = inner
            .snippets
            .values()
            .filter(|snip| {
                let Some(ref q) = needle else {
                    return true;
                };
                snip.title.to_lowercase().contains(q)
                    || snip.category.to_lowercase().contains(q)
                    || snip.shortcut.to_lowercase().contains(q)
                    || snip.body.to_lowercase().contains(q)
            })
            .cloned()
            .collect();

        list.sort_by(|a, b| {
            b.use_count
                .cmp(&a.use_count)
                .then_with(|| b.updated_at.cmp(&a.updated_at))
                .then_with(|| b.id.cmp(&a.id))
        });

        Ok(list)
    }

    /// Fetch a single snippet by `id`.
    pub fn get_snippet(&self, id: i64) -> Result<Option<Snippet>, String> {
        let inner = self.lock_inner()?;
        Ok(inner.snippets.get(&id).cloned())
    }

    /// Create or update an encrypted snippet.
    pub fn upsert_snippet(
        &self,
        id: Option<i64>,
        title: &str,
        category: &str,
        shortcut: &str,
        body: &str,
    ) -> Result<Snippet, String> {
        let clean_title = title.trim();
        if clean_title.is_empty() {
            return Err("snippet title cannot be empty".to_string());
        }
        let clean_category = category.trim().to_string();
        let clean_shortcut = shortcut.trim().to_string();

        let mut inner = self.lock_inner()?;
        let now = now_utc_iso();

        let secret = SnippetSecret {
            title: clean_title.to_string(),
            category: clean_category.clone(),
            shortcut: clean_shortcut.clone(),
            body: body.to_string(),
        };
        let secret_json = serde_json::to_vec(&secret)
            .map_err(|e| format!("failed to serialize snippet: {e}"))?;
        let (data_ct, data_nonce) = encrypt_bytes(&inner.master_key, &secret_json)?;

        let snippet = if let Some(existing_id) = id {
            let existing = inner
                .snippets
                .get(&existing_id)
                .ok_or_else(|| format!("snippet {existing_id} not found"))?
                .clone();

            inner
                .conn
                .execute(
                    "UPDATE snippets SET updated_at = ?1, data_nonce = ?2, data_ct = ?3 WHERE id = ?4",
                    params![now, data_nonce.as_slice(), data_ct, existing_id],
                )
                .map_err(|e| format!("failed to update snippet {existing_id}: {e}"))?;

            Snippet {
                id: existing_id,
                title: secret.title,
                category: clean_category,
                shortcut: clean_shortcut,
                body: secret.body,
                use_count: existing.use_count,
                created_at: existing.created_at,
                updated_at: now,
            }
        } else {
            inner
                .conn
                .execute(
                    "INSERT INTO snippets (use_count, created_at, updated_at, data_nonce, data_ct)
                     VALUES (0, ?1, ?2, ?3, ?4)",
                    params![now, now, data_nonce.as_slice(), data_ct],
                )
                .map_err(|e| format!("failed to insert snippet: {e}"))?;
            let new_id = inner.conn.last_insert_rowid();
            Snippet {
                id: new_id,
                title: secret.title,
                category: clean_category,
                shortcut: clean_shortcut,
                body: secret.body,
                use_count: 0,
                created_at: now.clone(),
                updated_at: now,
            }
        };

        inner.snippets.insert(snippet.id, snippet.clone());
        Ok(snippet)
    }

    /// Increment `use_count` for snippet `id`.
    pub fn increment_snippet_use(&self, id: i64) -> Result<(), String> {
        let mut inner = self.lock_inner()?;
        let changed = inner
            .conn
            .execute(
                "UPDATE snippets SET use_count = use_count + 1 WHERE id = ?1",
                params![id],
            )
            .map_err(|e| format!("failed to increment snippet use count: {e}"))?;
        if changed == 0 {
            return Err(format!("snippet {id} not found"));
        }
        if let Some(snip) = inner.snippets.get_mut(&id) {
            snip.use_count += 1;
        }
        Ok(())
    }

    /// Delete snippet `id`.
    pub fn delete_snippet(&self, id: i64) -> Result<bool, String> {
        let mut inner = self.lock_inner()?;
        let changed = inner
            .conn
            .execute("DELETE FROM snippets WHERE id = ?1", params![id])
            .map_err(|e| format!("failed to delete snippet {id}: {e}"))?;
        inner.snippets.remove(&id);
        Ok(changed > 0)
    }

    /// Collect encryption status, storage footprint, and source app distribution stats.
    pub fn stats(&self, db_path: Option<&Path>) -> Result<VaultStats, String> {
        let inner = self.lock_inner()?;

        let mut pinned_items = 0usize;
        let mut image_count = 0usize;
        let mut total_bytes = 0usize;
        let mut app_counts: HashMap<String, usize> = HashMap::new();

        for item in inner.items.values() {
            if item.summary.pinned {
                pinned_items += 1;
            }
            if item.summary.kind == ClipKind::Image || item.summary.has_image {
                image_count += 1;
            }
            total_bytes = total_bytes.saturating_add(item.summary.byte_size);
            if !item.summary.source_app.is_empty() {
                *app_counts
                    .entry(item.summary.source_app.clone())
                    .or_insert(0) += 1;
            }
        }

        let mut source_apps: Vec<(String, usize)> = app_counts.into_iter().collect();
        source_apps.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let db_file_bytes = db_path
            .and_then(|p| fs::metadata(p).ok())
            .map_or(0, |m| m.len());

        let key_hash = sha256_hex(&inner.master_key);
        let key_fingerprint = key_hash.chars().take(16).collect();

        #[cfg(target_os = "windows")]
        let key_storage = format!("Windows Credential Manager ({CRED_TARGET})");
        #[cfg(not(target_os = "windows"))]
        let key_storage = "OS CSPRNG Memory Key".to_string();

        Ok(VaultStats {
            total_items: inner.items.len(),
            pinned_items,
            snippet_count: inner.snippets.len(),
            image_count,
            total_bytes,
            db_file_bytes,
            encryption_algo: "AES-256-GCM (96-bit random nonce per item)".to_string(),
            key_storage,
            key_fingerprint,
            source_apps,
        })
    }

    /// Export all decrypted clips and snippets as formatted JSON.
    pub fn export_decrypted_json(&self) -> Result<String, String> {
        let inner = self.lock_inner()?;

        let mut clips = Vec::with_capacity(inner.ordered_ids.len());
        for &id in &inner.ordered_ids {
            let Some(indexed) = inner.items.get(&id) else {
                continue;
            };
            let payload = inner
                .load_payload_only(id)?
                .unwrap_or_default();
            clips.push(ClipItemDetail {
                summary: indexed.summary.clone(),
                text: payload.text,
                html: payload.html,
                rtf: payload.rtf,
                files: payload.files,
                file_meta: payload.file_meta,
            });
        }

        let mut snippets: Vec<Snippet> = inner.snippets.values().cloned().collect();
        snippets.sort_by_key(|s| s.id);

        let bundle = serde_json::json!({
            "exported_at": now_utc_iso(),
            "clip_count": clips.len(),
            "snippet_count": snippets.len(),
            "clips": clips,
            "snippets": snippets,
        });

        serde_json::to_string_pretty(&bundle)
            .map_err(|e| format!("failed to serialize vault export: {e}"))
    }

    /// Persist Paste Queue item IDs encrypted with AES-256-GCM inside SQLite (`app_state_enc`).
    pub fn save_encrypted_queue(&self, ids: &[i64]) -> Result<(), String> {
        let inner = self.lock_inner()?;
        let json = serde_json::to_vec(ids)
            .map_err(|e| format!("failed to serialize paste queue: {e}"))?;
        let (ct, nonce) = encrypt_bytes(&inner.master_key, &json)?;
        inner
            .conn
            .execute(
                "INSERT INTO app_state_enc (k, nonce, ct) VALUES ('paste_queue', ?1, ?2)
                 ON CONFLICT(k) DO UPDATE SET nonce = excluded.nonce, ct = excluded.ct",
                params![nonce.as_slice(), ct],
            )
            .map_err(|e| format!("failed to save encrypted paste queue: {e}"))?;
        Ok(())
    }

    /// Load and decrypt persisted Paste Queue item IDs, omitting IDs no longer in the vault.
    pub fn load_encrypted_queue(&self) -> Result<Vec<i64>, String> {
        let inner = self.lock_inner()?;
        let row: Option<(Vec<u8>, Vec<u8>)> = inner
            .conn
            .query_row(
                "SELECT nonce, ct FROM app_state_enc WHERE k = 'paste_queue'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("failed to query encrypted paste queue: {e}"))?;
        let Some((nonce_vec, ct)) = row else {
            return Ok(Vec::new());
        };
        let nonce: [u8; 12] = nonce_vec
            .try_into()
            .map_err(|_| "invalid encrypted paste queue nonce length".to_string())?;
        let plaintext = decrypt_bytes(&inner.master_key, &nonce, &ct)?;
        let ids: Vec<i64> = serde_json::from_slice(&plaintext)
            .map_err(|e| format!("failed to parse decrypted paste queue: {e}"))?;
        Ok(ids
            .into_iter()
            .filter(|id| inner.items.contains_key(id))
            .collect())
    }

    /// Export full vault (including PNG images & thumbnails) encrypted as a `.rcvault` AES-256-GCM bundle.
    pub fn export_encrypted_vault(&self) -> Result<Vec<u8>, String> {
        let inner = self.lock_inner()?;
        let mut clips = Vec::with_capacity(inner.ordered_ids.len());
        for &id in &inner.ordered_ids {
            let Some(indexed) = inner.items.get(&id) else {
                continue;
            };
            let payload = inner.load_payload_only(id)?.unwrap_or_default();
            clips.push(VaultBackupEntry {
                summary: indexed.summary.clone(),
                payload,
            });
        }
        let mut snippets: Vec<Snippet> = inner.snippets.values().cloned().collect();
        snippets.sort_by_key(|s| s.id);
        let bundle = VaultBackupBundle {
            exported_at: now_utc_iso(),
            clips,
            snippets,
        };
        let raw = serde_json::to_vec(&bundle)
            .map_err(|e| format!("failed to encode encrypted backup bundle: {e}"))?;
        let (ct, nonce) = encrypt_bytes(&inner.master_key, &raw)?;
        let envelope = EncryptedVaultEnvelope {
            format: "rcvault-v1".to_string(),
            cipher: "AES-256-GCM".to_string(),
            key_scope: "Windows Credential Manager (RustyClips/MasterKey)".to_string(),
            nonce_b64: base64::engine::general_purpose::STANDARD.encode(nonce),
            ct_b64: base64::engine::general_purpose::STANDARD.encode(ct),
        };
        serde_json::to_vec_pretty(&envelope)
            .map_err(|e| format!("failed to serialize encrypted vault envelope: {e}"))
    }

    /// Decrypt and import clips and snippets from a `.rcvault` encrypted backup bundle.
    pub fn import_encrypted_vault(
        &self,
        raw_envelope: &[u8],
        max_items: usize,
    ) -> Result<(usize, usize), String> {
        let envelope: EncryptedVaultEnvelope = serde_json::from_slice(raw_envelope)
            .map_err(|e| format!("invalid .rcvault bundle header: {e}"))?;
        if envelope.format != "rcvault-v1" {
            return Err(format!("unsupported vault bundle format: {}", envelope.format));
        }
        let nonce_bytes = base64::engine::general_purpose::STANDARD
            .decode(envelope.nonce_b64.trim())
            .map_err(|_| "corrupted .rcvault nonce encoding".to_string())?;
        let ct_bytes = base64::engine::general_purpose::STANDARD
            .decode(envelope.ct_b64.trim())
            .map_err(|_| "corrupted .rcvault ciphertext encoding".to_string())?;
        let nonce: [u8; 12] = nonce_bytes
            .try_into()
            .map_err(|_| "invalid .rcvault nonce length".to_string())?;

        let key = {
            let inner = self.lock_inner()?;
            inner.master_key
        };
        let plaintext = decrypt_bytes(&key, &nonce, &ct_bytes)?;
        let bundle: VaultBackupBundle = serde_json::from_slice(&plaintext)
            .map_err(|e| format!("corrupted decrypted vault bundle: {e}"))?;

        let mut clips_restored = 0usize;
        let limit = max_items.max(500);
        for entry in bundle.clips.into_iter().rev() {
            let was_pinned = entry.summary.pinned;
            let input = NewClipInput {
                kind: entry.summary.kind,
                sha256: entry.summary.sha256,
                preview: entry.summary.preview,
                payload: entry.payload,
                source_app: entry.summary.source_app,
                source_title: entry.summary.source_title,
                image_width: entry.summary.image_width,
                image_height: entry.summary.image_height,
                color_hex: entry.summary.color_hex,
                domain: entry.summary.domain,
            };
            let (summary, is_new) = self.insert_or_bump_inner(input, limit, true)?;
            if was_pinned {
                let _ = self.set_pinned(summary.id, true);
            }
            if is_new {
                clips_restored += 1;
            }
        }

        let existing_snippets = self.list_snippets(None)?;
        let mut snippets_restored = 0usize;
        for snip in bundle.snippets {
            let already = existing_snippets
                .iter()
                .any(|s| s.title == snip.title && s.body == snip.body);
            if !already {
                let _ = self.upsert_snippet(
                    None,
                    &snip.title,
                    &snip.category,
                    &snip.shortcut,
                    &snip.body,
                )?;
                snippets_restored += 1;
            }
        }

        Ok((clips_restored, snippets_restored))
    }
}

#[derive(Serialize, Deserialize)]
struct VaultBackupEntry {
    summary: ClipSummary,
    payload: ClipPayload,
}

#[derive(Serialize, Deserialize)]
struct VaultBackupBundle {
    exported_at: String,
    clips: Vec<VaultBackupEntry>,
    snippets: Vec<Snippet>,
}

#[derive(Serialize, Deserialize)]
struct EncryptedVaultEnvelope {
    format: String,
    cipher: String,
    key_scope: String,
    nonce_b64: String,
    ct_b64: String,
}

impl VaultInner {
    fn rebuild_order(&mut self) {
        let mut ids: Vec<i64> = self.items.keys().copied().collect();
        ids.sort_by(|a, b| {
            let (Some(item_a), Some(item_b)) = (self.items.get(a), self.items.get(b)) else {
                return b.cmp(a);
            };
            item_b
                .summary
                .pinned
                .cmp(&item_a.summary.pinned)
                .then_with(|| item_b.summary.updated_at.cmp(&item_a.summary.updated_at))
                .then_with(|| b.cmp(a))
        });
        self.ordered_ids = ids;
    }

    fn load_payload_only(&self, id: i64) -> Result<Option<ClipPayload>, String> {
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT payload_nonce, payload_ct FROM clips WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("failed to query clip payload: {e}"))?;

        let Some((nonce_bytes, ct)) = row else {
            return Ok(None);
        };
        let nonce = nonce_from_slice(&nonce_bytes)?;
        let plain = decrypt_bytes(&self.master_key, &nonce, &ct)?;
        Ok(Some(decode_payload(&plain)?))
    }
}

fn now_utc_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn nonce_from_slice(slice: &[u8]) -> Result<[u8; 12], String> {
    slice
        .try_into()
        .map_err(|_| format!("invalid AES-GCM nonce length {} (expected 12)", slice.len()))
}

fn count_lines(text: &str) -> usize {
    if text.is_empty() {
        0
    } else {
        text.lines().count().max(1)
    }
}

fn compute_payload_byte_size(payload: &ClipPayload) -> usize {
    payload.image_png.as_ref().map_or(0, Vec::len)
        + payload.text.as_ref().map_or(0, String::len)
        + payload.html.as_ref().map_or(0, String::len)
        + payload.rtf.as_ref().map_or(0, String::len)
        + payload.files.iter().map(String::len).sum::<usize>()
}

fn fallback_payload_sha256(payload: &ClipPayload) -> String {
    let mut hasher = Sha256::new();
    if let Some(ref t) = payload.text {
        hasher.update(b"T:");
        hasher.update(t.as_bytes());
    }
    if let Some(ref img) = payload.image_png {
        hasher.update(b"I:");
        hasher.update(img);
    }
    if !payload.files.is_empty() {
        hasher.update(b"F:");
        for f in &payload.files {
            hasher.update(f.as_bytes());
            hasher.update(b"\0");
        }
    }
    hex::encode(hasher.finalize())
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn build_search_text(
    text: Option<&str>,
    files: &[String],
    link_title: Option<&str>,
    link_description: Option<&str>,
    file_meta: &[FilePreviewInfo],
) -> String {
    let mut out = String::new();
    if let Some(t) = text {
        out.push_str(truncate_utf8_bytes(t, MAX_SEARCH_TEXT_BYTES));
    }
    if let Some(lt) = link_title
        && !lt.is_empty()
    {
        if !out.is_empty() {
            out.push('\n');
        }
        let remaining = MAX_SEARCH_TEXT_BYTES.saturating_sub(out.len());
        out.push_str(truncate_utf8_bytes(lt, remaining));
    }
    if let Some(ld) = link_description
        && !ld.is_empty()
    {
        if !out.is_empty() {
            out.push('\n');
        }
        let remaining = MAX_SEARCH_TEXT_BYTES.saturating_sub(out.len());
        out.push_str(truncate_utf8_bytes(ld, remaining));
    }
    if !files.is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        let joined = files.join("\n");
        let remaining = MAX_SEARCH_TEXT_BYTES.saturating_sub(out.len());
        out.push_str(truncate_utf8_bytes(&joined, remaining));
    }
    for fm in file_meta {
        if let Some(ref ex) = fm.text_excerpt
            && !ex.is_empty()
        {
            if !out.is_empty() {
                out.push('\n');
            }
            let remaining = MAX_SEARCH_TEXT_BYTES.saturating_sub(out.len());
            out.push_str(truncate_utf8_bytes(ex, remaining));
        }
    }
    out
}

fn build_search_blob_lower(summary: &ClipSummary, search_text: &str) -> String {
    let mut parts = vec![
        summary.preview.as_str(),
        search_text,
        summary.source_app.as_str(),
        summary.source_title.as_str(),
    ];
    if let Some(ref hex) = summary.color_hex {
        parts.push(hex.as_str());
    }
    if let Some(ref domain) = summary.domain {
        parts.push(domain.as_str());
    }
    if let Some(ref title) = summary.link_title {
        parts.push(title.as_str());
    }
    if let Some(ref site) = summary.link_site {
        parts.push(site.as_str());
    }
    if let Some(ref ext) = summary.file_ext {
        parts.push(ext.as_str());
    }
    let mut joined = parts.join("\n");
    for tag in &summary.tags {
        joined.push('\n');
        joined.push_str(tag);
    }
    joined.to_lowercase()
}

fn matches_filter(summary: &ClipSummary, filter: &str) -> bool {
    match filter {
        "all" => true,
        "pinned" => summary.pinned,
        "text" => matches!(
            summary.kind,
            ClipKind::Text | ClipKind::Email | ClipKind::Phone | ClipKind::Path
        ),
        "images" | "image" => summary.kind == ClipKind::Image || summary.has_image,
        "code" => summary.kind == ClipKind::Code,
        "links" | "link" | "url" | "urls" => summary.kind == ClipKind::Url,
        "files" | "file" => summary.kind == ClipKind::Files,
        "colors" | "color" => summary.kind == ClipKind::Color,
        "json" => summary.kind == ClipKind::Json,
        "email" => summary.kind == ClipKind::Email,
        "phone" => summary.kind == ClipKind::Phone,
        "path" => summary.kind == ClipKind::Path,
        _ => false,
    }
}

fn encode_payload(payload: &ClipPayload) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(
        64 + payload.text.as_ref().map_or(0, String::len)
            + payload.html.as_ref().map_or(0, String::len)
            + payload.rtf.as_ref().map_or(0, String::len)
            + payload.image_png.as_ref().map_or(0, Vec::len),
    );
    buf.extend_from_slice(PAYLOAD_MAGIC);
    write_opt_blob(&mut buf, payload.text.as_deref().map(str::as_bytes))?;
    write_opt_blob(&mut buf, payload.html.as_deref().map(str::as_bytes))?;
    write_opt_blob(&mut buf, payload.rtf.as_deref().map(str::as_bytes))?;
    write_opt_blob(&mut buf, payload.image_png.as_deref())?;

    let file_count = u32::try_from(payload.files.len())
        .map_err(|_| "too many files in clipboard payload".to_string())?;
    buf.extend_from_slice(&file_count.to_le_bytes());
    for file in &payload.files {
        write_blob(&mut buf, file.as_bytes())?;
    }

    if payload.link_title.is_some()
        || payload.link_description.is_some()
        || payload.link_site.is_some()
        || !payload.file_meta.is_empty()
    {
        #[derive(Serialize)]
        struct PayloadExt<'a> {
            link_title: &'a Option<String>,
            link_description: &'a Option<String>,
            link_site: &'a Option<String>,
            file_meta: &'a [FilePreviewInfo],
        }
        let ext = PayloadExt {
            link_title: &payload.link_title,
            link_description: &payload.link_description,
            link_site: &payload.link_site,
            file_meta: &payload.file_meta,
        };
        let ext_bytes = serde_json::to_vec(&ext)
            .map_err(|e| format!("failed to serialize payload preview extension: {e}"))?;
        buf.extend_from_slice(b"RCX1");
        write_blob(&mut buf, &ext_bytes)?;
    }
    Ok(buf)
}

fn write_opt_blob(buf: &mut Vec<u8>, data: Option<&[u8]>) -> Result<(), String> {
    match data {
        Some(bytes) => {
            buf.push(1);
            write_blob(buf, bytes)
        }
        None => {
            buf.push(0);
            Ok(())
        }
    }
}

fn write_blob(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), String> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| "clipboard payload field exceeds 4 GiB limit".to_string())?;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

fn decode_payload(raw: &[u8]) -> Result<ClipPayload, String> {
    if raw.len() < PAYLOAD_MAGIC.len() || &raw[..PAYLOAD_MAGIC.len()] != PAYLOAD_MAGIC {
        return Err("corrupted clipboard payload envelope header".to_string());
    }
    let mut pos = PAYLOAD_MAGIC.len();
    let text = read_opt_string(raw, &mut pos)?;
    let html = read_opt_string(raw, &mut pos)?;
    let rtf = read_opt_string(raw, &mut pos)?;
    let image_png = read_opt_bytes(raw, &mut pos)?;
    let file_count = read_u32(raw, &mut pos)? as usize;

    let mut files = Vec::with_capacity(file_count.min(4096));
    for _ in 0..file_count {
        files.push(read_string(raw, &mut pos)?);
    }

    let mut link_title = None;
    let mut link_description = None;
    let mut link_site = None;
    let mut file_meta = Vec::new();
    if raw.get(pos..pos + 4) == Some(b"RCX1") {
        pos += 4;
        let ext_bytes = read_bytes(raw, &mut pos)?;
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct PayloadExtOwned {
            link_title: Option<String>,
            link_description: Option<String>,
            link_site: Option<String>,
            file_meta: Vec<FilePreviewInfo>,
        }
        if let Ok(ext) = serde_json::from_slice::<PayloadExtOwned>(&ext_bytes) {
            link_title = ext.link_title;
            link_description = ext.link_description;
            link_site = ext.link_site;
            file_meta = ext.file_meta;
        }
    }

    Ok(ClipPayload {
        text,
        html,
        rtf,
        image_png,
        thumbnail_png: None,
        files,
        link_title,
        link_description,
        link_site,
        file_meta,
    })
}

fn read_u32(raw: &[u8], pos: &mut usize) -> Result<u32, String> {
    let end = pos
        .checked_add(4)
        .ok_or_else(|| "payload offset overflow".to_string())?;
    let slice = raw
        .get(*pos..end)
        .ok_or_else(|| "unexpected end of clipboard payload".to_string())?;
    *pos = end;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| "failed to read u32 length".to_string())?;
    Ok(u32::from_le_bytes(arr))
}

fn read_bytes(raw: &[u8], pos: &mut usize) -> Result<Vec<u8>, String> {
    let len = read_u32(raw, pos)? as usize;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| "payload length overflow".to_string())?;
    let slice = raw
        .get(*pos..end)
        .ok_or_else(|| "unexpected end of clipboard payload data".to_string())?;
    *pos = end;
    Ok(slice.to_vec())
}

fn read_string(raw: &[u8], pos: &mut usize) -> Result<String, String> {
    let bytes = read_bytes(raw, pos)?;
    String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in clipboard payload: {e}"))
}

fn read_opt_bytes(raw: &[u8], pos: &mut usize) -> Result<Option<Vec<u8>>, String> {
    let flag = *raw
        .get(*pos)
        .ok_or_else(|| "unexpected end of clipboard payload flag".to_string())?;
    *pos += 1;
    match flag {
        0 => Ok(None),
        1 => Ok(Some(read_bytes(raw, pos)?)),
        other => Err(format!("invalid optional field marker {other} in payload")),
    }
}

fn read_opt_string(raw: &[u8], pos: &mut usize) -> Result<Option<String>, String> {
    match read_opt_bytes(raw, pos)? {
        Some(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|e| format!("invalid UTF-8 in clipboard payload: {e}")),
        None => Ok(None),
    }
}

/// Produce a single-line UTF-8-safe preview string truncated to at most `max_chars` characters.
pub fn make_preview(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let char_len = normalized.chars().count();
    if char_len <= max_chars {
        return normalized;
    }
    if max_chars == 1 {
        return normalized.chars().take(1).collect();
    }
    let mut out: String = normalized.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

/// Classify clipboard text and extract normalized color hex or URL domain when applicable.
pub fn classify_text(text: &str) -> (ClipKind, Option<String>, Option<String>) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return (ClipKind::Text, None, None);
    }

    if let Some(hex_color) = parse_color_to_hex(trimmed) {
        return (ClipKind::Color, Some(hex_color), None);
    }

    if let Some(domain) = parse_http_url_domain(trimmed) {
        return (ClipKind::Url, None, Some(domain));
    }

    if ((trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']')))
        && serde_json::from_str::<serde_json::Value>(trimmed).is_ok()
    {
        return (ClipKind::Json, None, None);
    }

    if is_clean_email(trimmed) {
        return (ClipKind::Email, None, None);
    }

    if is_clean_phone(trimmed) {
        return (ClipKind::Phone, None, None);
    }

    if is_file_path(trimmed) {
        return (ClipKind::Path, None, None);
    }

    if looks_like_code(trimmed) {
        return (ClipKind::Code, None, None);
    }

    (ClipKind::Text, None, None)
}

fn parse_color_to_hex(trimmed: &str) -> Option<String> {
    if let Some(hex_body) = trimmed.strip_prefix('#') {
        if !hex_body.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let lower = hex_body.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        return match bytes.len() {
            3 => Some(format!(
                "#{}{}{}{}{}{}",
                bytes[0] as char,
                bytes[0] as char,
                bytes[1] as char,
                bytes[1] as char,
                bytes[2] as char,
                bytes[2] as char
            )),
            4 => Some(format!(
                "#{}{}{}{}{}{}{}{}",
                bytes[0] as char,
                bytes[0] as char,
                bytes[1] as char,
                bytes[1] as char,
                bytes[2] as char,
                bytes[2] as char,
                bytes[3] as char,
                bytes[3] as char
            )),
            6 | 8 => Some(format!("#{lower}")),
            _ => None,
        };
    }

    let lower = trimmed.to_ascii_lowercase();
    if let Some(inner) = lower
        .strip_prefix("rgb(")
        .or_else(|| lower.strip_prefix("rgba("))
        .and_then(|s| s.strip_suffix(')'))
    {
        return parse_rgb_inner(inner);
    }

    if let Some(inner) = lower
        .strip_prefix("hsl(")
        .or_else(|| lower.strip_prefix("hsla("))
        .and_then(|s| s.strip_suffix(')'))
    {
        return parse_hsl_inner(inner);
    }

    None
}

fn split_css_color_args(inner: &str) -> Option<(Vec<&str>, Option<&str>)> {
    let trimmed = inner.trim();
    if trimmed.contains(',') {
        let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        if parts.len() == 3 {
            Some((parts, None))
        } else if parts.len() == 4 {
            Some((parts[..3].to_vec(), Some(parts[3])))
        } else {
            None
        }
    } else {
        let (main_part, alpha_part) = match trimmed.split_once('/') {
            Some((left, right)) => (left.trim(), Some(right.trim())),
            None => (trimmed, None),
        };
        let parts: Vec<&str> = main_part.split_whitespace().collect();
        if parts.len() == 3 {
            Some((parts, alpha_part))
        } else {
            None
        }
    }
}

fn parse_rgb_channel(token: &str) -> Option<u8> {
    if let Some(pct_str) = token.strip_suffix('%') {
        let pct: f64 = pct_str.trim().parse().ok()?;
        if !(0.0..=100.0).contains(&pct) {
            return None;
        }
        return Some(((pct / 100.0) * 255.0).round() as u8);
    }
    let val: f64 = token.parse().ok()?;
    if !(0.0..=255.0).contains(&val) || (val.fract() != 0.0 && !token.contains('.')) {
        return None;
    }
    Some(val.round() as u8)
}

fn parse_alpha_byte(token: &str) -> Option<u8> {
    if let Some(pct_str) = token.strip_suffix('%') {
        let pct: f64 = pct_str.trim().parse().ok()?;
        if !(0.0..=100.0).contains(&pct) {
            return None;
        }
        return Some(((pct / 100.0) * 255.0).round() as u8);
    }
    let val: f64 = token.parse().ok()?;
    if !(0.0..=1.0).contains(&val) {
        return None;
    }
    Some((val * 255.0).round() as u8)
}

fn parse_rgb_inner(inner: &str) -> Option<String> {
    let (channels, alpha) = split_css_color_args(inner)?;
    let r = parse_rgb_channel(channels[0])?;
    let g = parse_rgb_channel(channels[1])?;
    let b = parse_rgb_channel(channels[2])?;
    match alpha {
        Some(a_tok) => {
            let a = parse_alpha_byte(a_tok)?;
            Some(format!("#{r:02x}{g:02x}{b:02x}{a:02x}"))
        }
        None => Some(format!("#{r:02x}{g:02x}{b:02x}")),
    }
}

fn parse_hue_degrees(token: &str) -> Option<f64> {
    if let Some(deg) = token.strip_suffix("deg") {
        deg.trim().parse::<f64>().ok()
    } else if let Some(turn) = token.strip_suffix("turn") {
        turn.trim().parse::<f64>().ok().map(|v| v * 360.0)
    } else if let Some(rad) = token.strip_suffix("rad") {
        rad.trim().parse::<f64>().ok().map(f64::to_degrees)
    } else if let Some(grad) = token.strip_suffix("grad") {
        grad.trim().parse::<f64>().ok().map(|v| v * 0.9)
    } else {
        token.parse::<f64>().ok()
    }
}

fn parse_pct_0_100(token: &str) -> Option<f64> {
    let pct_str = token.strip_suffix('%')?;
    let val: f64 = pct_str.trim().parse().ok()?;
    (0.0..=100.0).contains(&val).then_some(val)
}

fn parse_hsl_inner(inner: &str) -> Option<String> {
    let (channels, alpha) = split_css_color_args(inner)?;
    let h = parse_hue_degrees(channels[0])?;
    if !h.is_finite() {
        return None;
    }
    let s = parse_pct_0_100(channels[1])?;
    let l = parse_pct_0_100(channels[2])?;
    let (r, g, b) = hsl_to_rgb(h, s, l);
    match alpha {
        Some(a_tok) => {
            let a = parse_alpha_byte(a_tok)?;
            Some(format!("#{r:02x}{g:02x}{b:02x}{a:02x}"))
        }
        None => Some(format!("#{r:02x}{g:02x}{b:02x}")),
    }
}

fn hsl_to_rgb(h_deg: f64, s_pct: f64, l_pct: f64) -> (u8, u8, u8) {
    let h = h_deg.rem_euclid(360.0) / 360.0;
    let s = (s_pct / 100.0).clamp(0.0, 1.0);
    let l = (l_pct / 100.0).clamp(0.0, 1.0);
    if s == 0.0 {
        let v = (l * 255.0).round() as u8;
        return (v, v, v);
    }
    let q = if l < 0.5 {
        l * (1.0 + s)
    } else {
        l + s - l * s
    };
    let p = 2.0 * l - q;
    let hue_to_rgb = |t: f64| -> f64 {
        let t = t.rem_euclid(1.0);
        if t < 1.0 / 6.0 {
            p + (q - p) * 6.0 * t
        } else if t < 0.5 {
            q
        } else if t < 2.0 / 3.0 {
            p + (q - p) * (2.0 / 3.0 - t) * 6.0
        } else {
            p
        }
    };
    let r = (hue_to_rgb(h + 1.0 / 3.0) * 255.0).round() as u8;
    let g = (hue_to_rgb(h) * 255.0).round() as u8;
    let b = (hue_to_rgb(h - 1.0 / 3.0) * 255.0).round() as u8;
    (r, g, b)
}

fn parse_http_url_domain(trimmed: &str) -> Option<String> {
    if trimmed.chars().any(char::is_whitespace) {
        return None;
    }
    let rest = if trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        &trimmed[8..]
    } else if trimmed
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    {
        &trimmed[7..]
    } else {
        return None;
    };

    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        let close = host_port.find(']')?;
        &host_port[..=close]
    } else {
        host_port.split(':').next()?
    };

    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'[' | b']' | b':'))
    {
        return None;
    }

    Some(host.to_ascii_lowercase())
}

fn is_clean_email(trimmed: &str) -> bool {
    if trimmed.chars().any(char::is_whitespace) || trimmed.len() > 254 {
        return false;
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return false;
    }
    let local_valid = local.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'.' | b'_' | b'%' | b'+' | b'-' | b'!' | b'#' | b'$' | b'&' | b'\'' | b'*' | b'/'
                    | b'=' | b'?' | b'^' | b'`' | b'{' | b'|' | b'}' | b'~'
            )
    });
    if !local_valid || !domain.contains('.') {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    let Some(tld) = labels.last() else {
        return false;
    };
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn is_clean_phone(trimmed: &str) -> bool {
    if trimmed.contains('\n') || trimmed.contains('\r') || trimmed.len() > 32 {
        return false;
    }
    // Avoid misclassifying ISO YYYY-MM-DD dates as phone numbers.
    let bytes = trimmed.as_bytes();
    if bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return false;
    }

    let mut digits = 0usize;
    let mut paren_balance = 0i32;
    let mut has_plus = false;
    let mut has_formatting = false;

    for (idx, ch) in trimmed.chars().enumerate() {
        match ch {
            '0'..='9' => digits += 1,
            '+' => {
                if idx != 0 {
                    return false;
                }
                has_plus = true;
            }
            '(' => {
                paren_balance += 1;
                has_formatting = true;
            }
            ')' => {
                paren_balance -= 1;
                if paren_balance < 0 {
                    return false;
                }
                has_formatting = true;
            }
            ' ' | '-' => has_formatting = true,
            _ => return false,
        }
    }

    paren_balance == 0 && (7..=15).contains(&digits) && (has_plus || has_formatting || digits >= 10)
}

fn is_file_path(trimmed: &str) -> bool {
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return false;
    }
    let bytes = trimmed.as_bytes();

    // Windows drive path: C:\... or C:/...
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        return true;
    }

    // Windows UNC path: \\server\share...
    if let Some(after_unc) = trimmed.strip_prefix(r"\\") {
        return after_unc.contains('\\')
            && !after_unc.starts_with('\\')
            && !after_unc.trim().is_empty();
    }

    // Windows environment variable path: %APPDATA%\...
    if let Some(after_open) = trimmed.strip_prefix('%')
        && let Some((env_name, rest)) = after_open.split_once('%')
    {
        return !env_name.is_empty()
            && env_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && (rest.starts_with('\\') || rest.starts_with('/'));
    }

    // POSIX / home path: /usr/bin, ~/config (excluding // or /* comments and HTML/operators)
    if let Some(after_tilde) = trimmed.strip_prefix("~/") {
        return !after_tilde.is_empty()
            && !after_tilde.starts_with(' ')
            && !trimmed.contains([';', '{', '}', '<', '>', '"']);
    }

    if trimmed.starts_with('/')
        && !trimmed.starts_with("//")
        && !trimmed.starts_with("/*")
        && trimmed.len() >= 2
        && !trimmed[1..].starts_with(' ')
        && !trimmed.contains([';', '{', '}', '<', '>', '"', '\n'])
    {
        return bytes[1].is_ascii_alphanumeric() || matches!(bytes[1], b'.' | b'_' | b'~');
    }

    false
}

fn looks_like_code(trimmed: &str) -> bool {
    if trimmed.starts_with("#!") {
        return true;
    }

    let prefixes = [
        "fn ",
        "pub fn ",
        "async fn ",
        "pub async fn ",
        "struct ",
        "pub struct ",
        "enum ",
        "pub enum ",
        "trait ",
        "impl ",
        "def ",
        "async def ",
        "class ",
        "function ",
        "async function ",
        "const ",
        "let ",
        "var ",
        "import ",
        "export ",
        "package ",
        "#include ",
        "#[",
    ];
    if prefixes.iter().any(|p| trimmed.starts_with(p)) {
        return true;
    }

    // Check line-start keywords across multi-line blocks.
    let line_start_keywords = [
        "fn ",
        "pub fn ",
        "def ",
        "class ",
        "function ",
        "const ",
        "let ",
        "import ",
        "export ",
        "use ",
        "return ",
    ];
    let has_keyword_line = trimmed.lines().any(|line| {
        let l = line.trim_start();
        line_start_keywords.iter().any(|kw| l.starts_with(kw))
    });
    if has_keyword_line {
        return true;
    }

    // SQL statements (uppercase keywords or clear SQL clause pairing).
    let sql_starts = ["SELECT ", "INSERT ", "UPDATE ", "DELETE ", "CREATE TABLE", "ALTER TABLE"];
    if sql_starts.iter().any(|kw| trimmed.starts_with(kw)) {
        return true;
    }
    let upper = trimmed.to_ascii_uppercase();
    if (upper.starts_with("SELECT ") && upper.contains(" FROM "))
        || (upper.starts_with("INSERT INTO ") && upper.contains(" VALUES"))
        || (upper.starts_with("UPDATE ") && upper.contains(" SET "))
        || (upper.starts_with("DELETE FROM "))
    {
        return true;
    }

    // HTML / XML / JSX tags.
    if trimmed.contains("</") && trimmed.contains('<') && trimmed.contains('>') {
        return true;
    }

    // Characteristic code tokens.
    if trimmed.contains("=>")
        || trimmed.contains("::")
        || (trimmed.contains('{') && trimmed.contains(';'))
        || (trimmed.contains("->") && (trimmed.contains('(') || trimmed.contains('{')))
    {
        return true;
    }

    // Multi-line indented block with code punctuation.
    let lines: Vec<&str> = trimmed.lines().collect();
    if lines.len() >= 2 {
        let has_indent = lines
            .iter()
            .any(|l| l.starts_with("    ") || l.starts_with('\t'));
        let has_syntax = trimmed.contains(';')
            || trimmed.contains('{')
            || trimmed.contains('}')
            || trimmed.contains("()");
        if has_indent && has_syntax {
            return true;
        }
    }

    false
}

/// Apply a deterministic quick-transform operation (`pretty_json`, `minify_json`, `strip_utm`,
/// `upper`, `lower`, `title_case`, `trim`, `base64_decode`, `base64_encode`).
pub fn apply_transform(text: &str, op: &str) -> Result<String, String> {
    match op.trim() {
        "pretty_json" => {
            let val: serde_json::Value = serde_json::from_str(text.trim())
                .map_err(|e| format!("Invalid JSON: {e}"))?;
            serde_json::to_string_pretty(&val)
                .map_err(|e| format!("Failed to format JSON: {e}"))
        }
        "minify_json" => {
            let val: serde_json::Value = serde_json::from_str(text.trim())
                .map_err(|e| format!("Invalid JSON: {e}"))?;
            serde_json::to_string(&val)
                .map_err(|e| format!("Failed to minify JSON: {e}"))
        }
        "strip_utm" => strip_tracking_params(text),
        "upper" => Ok(text.to_uppercase()),
        "lower" => Ok(text.to_lowercase()),
        "title_case" => Ok(to_title_case(text)),
        "trim" => Ok(text.trim().to_string()),
        "base64_decode" => decode_base64_utf8(text),
        "base64_encode" => Ok(base64::engine::general_purpose::STANDARD.encode(text.as_bytes())),
        other => Err(format!("Unknown transform operation: {other}")),
    }
}

fn strip_tracking_params(text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err("strip_utm requires a single-line URL".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return Err("strip_utm requires an http:// or https:// URL".to_string());
    }

    let (before_frag, frag_opt) = match trimmed.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (trimmed, None),
    };

    let rebuilt = match before_frag.split_once('?') {
        Some((base, query)) => {
            let kept: Vec<&str> = query
                .split('&')
                .filter(|param| !param.is_empty())
                .filter(|param| {
                    let key = param.split('=').next().unwrap_or("").to_ascii_lowercase();
                    !(key.starts_with("utm_")
                        || matches!(
                            key.as_str(),
                            "fbclid" | "gclid" | "mc_cid" | "mc_eid" | "igshid" | "si"
                        ))
                })
                .collect();

            if kept.is_empty() {
                base.to_string()
            } else {
                format!("{base}?{}", kept.join("&"))
            }
        }
        None => before_frag.to_string(),
    };

    Ok(match frag_opt {
        Some(frag) => format!("{rebuilt}#{frag}"),
        None => rebuilt,
    })
}

fn to_title_case(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at_word_start = true;
    let mut prev_was_alpha = false;

    for ch in text.chars() {
        if ch.is_alphanumeric() {
            if at_word_start {
                for uc in ch.to_uppercase() {
                    out.push(uc);
                }
                at_word_start = false;
            } else {
                for lc in ch.to_lowercase() {
                    out.push(lc);
                }
            }
            prev_was_alpha = true;
        } else {
            out.push(ch);
            at_word_start = !(prev_was_alpha && (ch == '\'' || ch == '\u{2019}'));
            prev_was_alpha = false;
        }
    }
    out
}

fn decode_base64_utf8(text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("Base64 input is empty".to_string());
    }
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    let engines = [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for engine in engines {
        if let Ok(bytes) = engine.decode(&compact) {
            return String::from_utf8(bytes)
                .map_err(|e| format!("Decoded Base64 is not valid UTF-8: {e}"));
        }
    }
    Err("Invalid Base64 input".to_string())
}

/// Expand dynamic snippet macros (`{{date}}`, `{{time}}`, `{{iso}}`, `{{uuid}}`, `{{clip}}`) in a single pass.
pub fn expand_snippet_macros(template: &str, latest_clip: Option<&str>) -> String {
    let now = Local::now();
    let date_str = now.format("%Y-%m-%d").to_string();
    let time_str = now.format("%H:%M:%S").to_string();
    let iso_str = now.to_rfc3339_opts(SecondsFormat::Secs, false);
    let clip_str = latest_clip.unwrap_or("");

    let mut out = String::with_capacity(template.len());
    let mut rest = template;

    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        if let Some(end) = after_open.find("}}") {
            let token = &after_open[..end];
            match token {
                "date" => out.push_str(&date_str),
                "time" => out.push_str(&time_str),
                "iso" => out.push_str(&iso_str),
                "uuid" => out.push_str(&Uuid::new_v4().to_string()),
                "clip" => out.push_str(clip_str),
                other => {
                    out.push_str("{{");
                    out.push_str(other);
                    out.push_str("}}");
                }
            }
            rest = &after_open[end + 2..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn make_text_input(text: &str, app: &str) -> NewClipInput {
        let (kind, color_hex, domain) = classify_text(text);
        NewClipInput {
            kind,
            sha256: sha256_hex(text.as_bytes()),
            preview: make_preview(text, 160),
            payload: ClipPayload {
                text: Some(text.to_string()),
                ..Default::default()
            },
            source_app: app.to_string(),
            source_title: format!("{app} window"),
            image_width: None,
            image_height: None,
            color_hex,
            domain,
        }
    }

    #[test]
    fn aes_gcm_roundtrip_wrong_key_and_tampering() {
        let key = test_key(0x42);
        let wrong_key = test_key(0x99);
        let plaintext = b"Top secret clip payload \xF0\x9F\x94\x92";

        let (mut ct, nonce) = encrypt_bytes(&key, plaintext).expect("encrypt should succeed");
        let decrypted = decrypt_bytes(&key, &nonce, &ct).expect("decrypt should succeed");
        assert_eq!(decrypted, plaintext);

        // Wrong key must fail.
        assert!(decrypt_bytes(&wrong_key, &nonce, &ct).is_err());

        // Tampered ciphertext must fail authentication.
        ct[0] ^= 0xFF;
        assert!(decrypt_bytes(&key, &nonce, &ct).is_err());

        // Tampered nonce must fail authentication.
        ct[0] ^= 0xFF;
        let mut bad_nonce = nonce;
        bad_nonce[0] ^= 0x01;
        assert!(decrypt_bytes(&key, &bad_nonce, &ct).is_err());
    }

    #[test]
    fn dedup_bumps_preserving_pinned_and_tags_and_prunes_unpinned_only() {
        let vault = Vault::open_in_memory(test_key(0x11)).expect("vault open");

        let (first, is_new1) = vault
            .insert_or_bump(make_text_input("alpha", "Code.exe"), 3)
            .expect("insert 1");
        assert!(is_new1);
        assert!(vault.set_pinned(first.id, true).expect("pin first"));
        assert!(vault
            .set_tags(first.id, vec!["work".into(), "Work".into(), "  rust ".into()])
            .expect("set tags"));

        let (second, is_new2) = vault
            .insert_or_bump(make_text_input("beta", "Notepad.exe"), 3)
            .expect("insert 2");
        assert!(is_new2);

        // Duplicate of "alpha" should bump copy_count and preserve pinned + tags.
        let (bumped, is_new_dup) = vault
            .insert_or_bump(make_text_input("alpha", "WindowsTerminal.exe"), 3)
            .expect("bump dup");
        assert!(!is_new_dup);
        assert_eq!(bumped.id, first.id);
        assert_eq!(bumped.copy_count, 2);
        assert!(bumped.pinned);
        assert_eq!(bumped.tags, vec!["work".to_string(), "rust".to_string()]);
        assert_eq!(bumped.source_app, "WindowsTerminal.exe");

        // Insert 2 more distinct items with max_items = 3 -> oldest unpinned ("beta") is pruned,
        // while pinned ("alpha") is preserved.
        let (third, _) = vault
            .insert_or_bump(make_text_input("gamma", "Code.exe"), 3)
            .expect("insert 3");
        let (fourth, _) = vault
            .insert_or_bump(make_text_input("delta", "Code.exe"), 3)
            .expect("insert 4");

        let all = vault
            .list_clips(&ClipQuery::default())
            .expect("list all clips");
        let ids: Vec<i64> = all.iter().map(|c| c.id).collect();
        assert_eq!(ids.len(), 3);
        assert!(ids.contains(&first.id), "pinned item must never be pruned");
        assert!(!ids.contains(&second.id), "oldest unpinned item must be pruned");
        assert!(ids.contains(&third.id));
        assert!(ids.contains(&fourth.id));
        assert_eq!(ids[0], first.id, "pinned items sort first");
    }

    #[test]
    fn sqlite_stores_no_plaintext_clip_or_snippet_content() {
        let key = test_key(0x77);
        let vault = Vault::open_in_memory(key).expect("vault open");
        let secret_clip = "SUPER_SECRET_PASSWORD_12345";
        let secret_snip = "SECRET_SNIPPET_BODY_99999";

        let (summary, _) = vault
            .insert_or_bump(make_text_input(secret_clip, "Code.exe"), 100)
            .expect("insert");
        let _snip = vault
            .upsert_snippet(None, "Secret Title", "Auth", "sec", secret_snip)
            .expect("insert snippet");

        let inner = vault.lock_inner().expect("lock");
        let (meta_ct, payload_ct): (Vec<u8>, Vec<u8>) = inner
            .conn
            .query_row(
                "SELECT meta_ct, payload_ct FROM clips WHERE id = ?1",
                params![summary.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("query raw blobs");

        assert!(
            !meta_ct
                .windows(secret_clip.len())
                .any(|w| w == secret_clip.as_bytes())
        );
        assert!(
            !payload_ct
                .windows(secret_clip.len())
                .any(|w| w == secret_clip.as_bytes())
        );

        let snip_ct: Vec<u8> = inner
            .conn
            .query_row("SELECT data_ct FROM snippets LIMIT 1", [], |r| r.get(0))
            .expect("query raw snippet blob");
        assert!(
            !snip_ct
                .windows(secret_snip.len())
                .any(|w| w == secret_snip.as_bytes())
        );
    }

    #[test]
    fn smart_classifier_covers_all_kinds() {
        assert_eq!(
            classify_text("#F80"),
            (ClipKind::Color, Some("#ff8800".to_string()), None)
        );
        assert_eq!(
            classify_text("#FF6B22"),
            (ClipKind::Color, Some("#ff6b22".to_string()), None)
        );
        assert_eq!(
            classify_text("#f0a8"),
            (ClipKind::Color, Some("#ff00aa88".to_string()), None)
        );
        assert_eq!(
            classify_text("rgb(255, 107, 34)"),
            (ClipKind::Color, Some("#ff6b22".to_string()), None)
        );
        assert_eq!(
            classify_text("rgba(255, 0, 0, 0.5)"),
            (ClipKind::Color, Some("#ff000080".to_string()), None)
        );
        assert_eq!(
            classify_text("hsl(120, 100%, 50%)"),
            (ClipKind::Color, Some("#00ff00".to_string()), None)
        );

        assert_eq!(
            classify_text(r#"{"name":"rusty","ok":true}"#),
            (ClipKind::Json, None, None)
        );
        assert_eq!(
            classify_text("https://Docs.RS/rusqlite/latest/?utm_source=x"),
            (ClipKind::Url, None, Some("docs.rs".to_string()))
        );
        assert_eq!(
            classify_text("dev.user+clips@example.com"),
            (ClipKind::Email, None, None)
        );
        assert_eq!(
            classify_text("+1 (555) 234-5678"),
            (ClipKind::Phone, None, None)
        );
        assert_eq!(
            classify_text(r"C:\Users\ASUS\CascadeProjects\rusty-clips\src\vault.rs"),
            (ClipKind::Path, None, None)
        );
        assert_eq!(
            classify_text(r"\\fileserver\public\notes.txt"),
            (ClipKind::Path, None, None)
        );
        assert_eq!(
            classify_text(r"%APPDATA%\rusty-clips\config.json"),
            (ClipKind::Path, None, None)
        );
        assert_eq!(
            classify_text("/usr/local/bin/cargo"),
            (ClipKind::Path, None, None)
        );
        assert_eq!(
            classify_text("fn main() { println!(\"hello\"); }"),
            (ClipKind::Code, None, None)
        );
        assert_eq!(
            classify_text("SELECT id, pinned FROM clips WHERE pinned = 1;"),
            (ClipKind::Code, None, None)
        );
        assert_eq!(
            classify_text("Just a plain reminder for tomorrow."),
            (ClipKind::Text, None, None)
        );
    }

    #[test]
    fn transforms_work_accurately() {
        let pretty = apply_transform(r#"{"b":2,"a":1}"#, "pretty_json").expect("pretty");
        assert!(pretty.contains('\n'));
        let minified = apply_transform(&pretty, "minify_json").expect("minify");
        assert_eq!(minified, r#"{"a":1,"b":2}"#);

        assert_eq!(
            apply_transform(
                "https://example.com/item?utm_source=tw&id=99&fbclid=xyz&gclid=1&si=abc#specs",
                "strip_utm"
            )
            .expect("strip_utm"),
            "https://example.com/item?id=99#specs"
        );
        assert_eq!(
            apply_transform(
                "https://example.com/item?utm_medium=email&mc_cid=12&mc_eid=34&igshid=56#top",
                "strip_utm"
            )
            .expect("strip_utm all removed"),
            "https://example.com/item#top"
        );

        assert_eq!(apply_transform("Rusty Clips", "upper").expect("upper"), "RUSTY CLIPS");
        assert_eq!(apply_transform("Rusty Clips", "lower").expect("lower"), "rusty clips");
        assert_eq!(
            apply_transform("hello WORLD don't stop", "title_case").expect("title_case"),
            "Hello World Don't Stop"
        );
        assert_eq!(apply_transform("  padded \n ", "trim").expect("trim"), "padded");

        let encoded = apply_transform("Rusty 🔒", "base64_encode").expect("b64 enc");
        let decoded = apply_transform(&encoded, "base64_decode").expect("b64 dec");
        assert_eq!(decoded, "Rusty 🔒");
    }

    #[test]
    fn snippet_crud_and_macro_expansion() {
        let vault = Vault::open_in_memory(test_key(0x55)).expect("vault open");

        let created = vault
            .upsert_snippet(
                None,
                "Debug Note",
                "Work",
                "!dbg",
                "Date={{date}} Time={{time}} ISO={{iso}} ID1={{uuid}} ID2={{uuid}} Clip={{clip}}",
            )
            .expect("create snippet");
        assert_eq!(created.use_count, 0);

        vault.increment_snippet_use(created.id).expect("inc use");
        let fetched = vault
            .get_snippet(created.id)
            .expect("get")
            .expect("exists");
        assert_eq!(fetched.use_count, 1);

        let updated = vault
            .upsert_snippet(
                Some(created.id),
                "Debug Note v2",
                "Work",
                "!dbg",
                &fetched.body,
            )
            .expect("update snippet");
        assert_eq!(updated.title, "Debug Note v2");
        assert_eq!(updated.use_count, 1);

        let listed = vault.list_snippets(Some("v2")).expect("list snippets");
        assert_eq!(listed.len(), 1);

        // Include macro-like literal in latest_clip to ensure single-pass expansion does not re-expand it.
        let expanded = expand_snippet_macros(&updated.body, Some("{{uuid}} literal"));
        assert!(!expanded.contains("{{date}}"));
        assert!(!expanded.contains("{{time}}"));
        assert!(!expanded.contains("{{iso}}"));
        assert!(!expanded.contains("ID1={{uuid}}"));
        assert!(expanded.ends_with("Clip={{uuid}} literal"));

        // Extract the two generated UUIDs and confirm they differ and parse cleanly.
        let id1_part = expanded
            .split("ID1=")
            .nth(1)
            .and_then(|s| s.split(" ID2=").next())
            .expect("id1");
        let id2_part = expanded
            .split("ID2=")
            .nth(1)
            .and_then(|s| s.split(" Clip=").next())
            .expect("id2");
        assert_ne!(id1_part, id2_part);
        assert!(Uuid::parse_str(id1_part).is_ok());
        assert!(Uuid::parse_str(id2_part).is_ok());

        assert!(vault.delete_snippet(created.id).expect("delete snippet"));
        assert!(vault.get_snippet(created.id).expect("get deleted").is_none());
    }

    #[test]
    fn make_preview_is_utf8_safe_and_update_text_reclassifies() {
        let preview = make_preview("🚀🔥✨🎉 café", 4);
        assert_eq!(preview, "🚀🔥✨…");
        assert_eq!(make_preview("hello\n  world", 20), "hello world");

        let vault = Vault::open_in_memory(test_key(0x33)).expect("vault");
        let mut input = make_text_input("plain note", "Notepad.exe");
        input.payload.html = Some("<b>plain note</b>".to_string());
        let (item, _) = vault.insert_or_bump(input, 100).expect("insert");
        assert!(item.has_html);

        let edited = vault
            .update_clip_text(item.id, "https://rust-lang.org/learn")
            .expect("edit text");
        assert_eq!(edited.kind, ClipKind::Url);
        assert_eq!(edited.domain.as_deref(), Some("rust-lang.org"));
        assert!(!edited.has_html);
        assert_eq!(
            vault.latest_text_clip().expect("latest").as_deref(),
            Some("https://rust-lang.org/learn")
        );
    }

    #[test]
    fn image_thumbnail_payload_filtering_stats_purge_and_disk_persistence() {
        let dir = std::env::temp_dir().join(format!(
            "rusty_clips_vault_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let db_path = dir.join("clipboard.db");
        let key = test_key(0xAB);

        {
            let vault = Vault::open(&db_path, key).expect("open file vault");

            // Image clip with separate encrypted thumbnail + payload.
            let img_bytes = vec![0x89, b'P', b'N', b'G', 1, 2, 3, 4];
            let thumb_bytes = vec![0x89, b'P', b'N', b'G', 9, 8];
            let (img_sum, is_new) = vault
                .insert_or_bump(
                    NewClipInput {
                        kind: ClipKind::Image,
                        sha256: sha256_hex(&img_bytes),
                        preview: "Image 1920×1080".to_string(),
                        payload: ClipPayload {
                            image_png: Some(img_bytes.clone()),
                            thumbnail_png: Some(thumb_bytes.clone()),
                            ..Default::default()
                        },
                        source_app: "SnippingTool.exe".to_string(),
                        source_title: "Screenshot".to_string(),
                        image_width: Some(1920),
                        image_height: Some(1080),
                        color_hex: None,
                        domain: None,
                    },
                    500,
                )
                .expect("insert image");
            assert!(is_new);
            assert!(img_sum.has_image);
            assert_eq!(
                vault.get_clip_thumbnail(img_sum.id).expect("thumb"),
                Some(thumb_bytes.clone())
            );
            assert_eq!(
                vault.get_clip_image(img_sum.id).expect("image"),
                Some(img_bytes.clone())
            );
            let full = vault
                .get_clip_payload(img_sum.id)
                .expect("payload")
                .expect("some payload");
            assert_eq!(full.image_png, Some(img_bytes));
            assert_eq!(full.thumbnail_png, Some(thumb_bytes));
            let detail = vault
                .get_clip_detail(img_sum.id)
                .expect("detail")
                .expect("some detail");
            assert!(detail.summary.has_thumbnail);

            // Insert URL and Code clips, test filtering, search, tags, stats, and export.
            let (url_sum, _) = vault
                .insert_or_bump(
                    make_text_input("https://example.org/docs", "chrome.exe"),
                    500,
                )
                .expect("insert url");
            vault
                .set_tags(url_sum.id, vec!["docs".to_string()])
                .expect("tag");
            vault
                .insert_or_bump(
                    make_text_input("fn test() { let x = 1; }", "Code.exe"),
                    500,
                )
                .expect("insert code");

            let links = vault
                .list_clips(&ClipQuery {
                    filter: Some("links".to_string()),
                    tag: Some("DOCS".to_string()),
                    ..Default::default()
                })
                .expect("list links");
            assert_eq!(links.len(), 1);
            assert_eq!(links[0].id, url_sum.id);

            let images = vault
                .list_clips(&ClipQuery {
                    filter: Some("images".to_string()),
                    ..Default::default()
                })
                .expect("list images");
            assert_eq!(images.len(), 1);

            let stats = vault.stats(Some(&db_path)).expect("stats");
            assert_eq!(stats.total_items, 3);
            assert_eq!(stats.image_count, 1);
            assert!(stats.db_file_bytes > 0);

            let exported = vault.export_decrypted_json().expect("export");
            assert!(exported.contains("https://example.org/docs"));

            // Simulate expired unpinned row vs pinned row and test purge_expired.
            vault.set_pinned(img_sum.id, true).expect("pin image");
            {
                let old_ts = (Utc::now() - Duration::days(45))
                    .to_rfc3339_opts(SecondsFormat::Micros, true);
                let mut inner = vault.lock_inner().expect("lock");
                inner
                    .conn
                    .execute(
                        "UPDATE clips SET updated_at = ?1 WHERE id IN (?2, ?3)",
                        params![old_ts, img_sum.id, url_sum.id],
                    )
                    .expect("backdate");
                if let Some(i) = inner.items.get_mut(&img_sum.id) {
                    i.summary.updated_at = old_ts.clone();
                }
                if let Some(u) = inner.items.get_mut(&url_sum.id) {
                    u.summary.updated_at = old_ts;
                }
                inner.rebuild_order();
            }

            assert_eq!(vault.purge_expired(0).expect("keep forever"), 0);
            assert_eq!(vault.purge_expired(30).expect("purge >30d"), 1);
            assert!(vault.get_clip_summary(img_sum.id).expect("sum").is_some());
            assert!(vault.get_clip_summary(url_sum.id).expect("sum").is_none());
        }

        // Reopen with wrong key must fail; correct key succeeds and restores items.
        assert!(Vault::open(&db_path, test_key(0x00)).is_err());
        let reopened = Vault::open(&db_path, key).expect("reopen");
        assert_eq!(
            reopened
                .list_clips(&ClipQuery::default())
                .expect("list")
                .len(),
            2
        );
        assert_eq!(reopened.clear_unpinned().expect("clear unpinned"), 1);
        assert_eq!(
            reopened
                .list_clips(&ClipQuery::default())
                .expect("list")
                .len(),
            1
        );

        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hmac_digests_encrypted_queue_and_rcvault_backup_roundtrip() {
        let key = test_key(0x5A);
        let vault = Vault::open_in_memory(key).expect("open vault");
        let secret = "super_sensitive_token_9988";
        let raw_digest = sha256_hex(secret.as_bytes());
        let (c1, _) = vault
            .insert_or_bump(make_text_input(secret, "Code.exe"), 50)
            .expect("insert");
        let (c2, _) = vault
            .insert_or_bump(make_text_input("second item", "Notepad.exe"), 50)
            .expect("insert 2");

        // Stored digest in SQLite must NOT equal unkeyed SHA-256.
        assert_ne!(c1.sha256, raw_digest);
        assert_eq!(c1.sha256, hmac_sha256_hex(&key, raw_digest.as_bytes()));

        // Persisted paste queue encrypts cleanly into app_state_enc.
        vault
            .save_encrypted_queue(&[c1.id, c2.id, 999999])
            .expect("save encrypted queue");
        assert_eq!(vault.load_encrypted_queue().expect("load queue"), vec![c1.id, c2.id]);
        {
            let inner = vault.lock_inner().expect("lock");
            let ct: Vec<u8> = inner
                .conn
                .query_row(
                    "SELECT ct FROM app_state_enc WHERE k = 'paste_queue'",
                    [],
                    |r| r.get(0),
                )
                .expect("raw row");
            let ct_str = String::from_utf8_lossy(&ct);
            assert!(ct.len() >= 16);
            assert!(!ct_str.contains("999999"));
            assert!(!ct_str.contains(&format!("[{},{}]", c1.id, c2.id)));
        }

        // Encrypted .rcvault export contains zero plaintext and restores into another vault with same key.
        vault.set_pinned(c1.id, true).expect("pin");
        vault
            .upsert_snippet(None, "Sig", "General", "!sig", "Best regards {{date}}")
            .expect("snippet");
        let rcvault = vault.export_encrypted_vault().expect("export .rcvault");
        let rcvault_text = String::from_utf8_lossy(&rcvault);
        assert!(rcvault_text.contains("rcvault-v1"));
        assert!(!rcvault_text.contains(secret));
        assert!(!rcvault_text.contains("Best regards"));

        let restored = Vault::open_in_memory(key).expect("open target vault");
        let (clips_n, snips_n) = restored
            .import_encrypted_vault(&rcvault, 100)
            .expect("import .rcvault");
        assert_eq!(clips_n, 2);
        assert_eq!(snips_n, 1);
        let listed = restored.list_clips(&ClipQuery::default()).expect("list");
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().any(|c| c.pinned && c.preview.contains(secret)));
        assert!(Vault::open_in_memory(test_key(0x11))
            .expect("wrong key vault")
            .import_encrypted_vault(&rcvault, 100)
            .is_err());
    }
}
