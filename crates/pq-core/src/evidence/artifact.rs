//! Artifact storage: raw evidence (HTML, JSON responses, certificate DER)
//! preserved verbatim as compressed, BLAKE3-content-addressed files,
//! deduplicated globally.
//!
//! Identity is the BLAKE3 of the *original uncompressed bytes*; compression
//! (Zstandard) is metadata stored in the catalog. The [`ArtifactStore`] trait
//! is the seam for future backends (SQLite-blob, packed, object); v1 ships
//! the filesystem backend.
//!
//! Layout (ruled 2026-12-02): files live under their capture day,
//! `<root>/YYYY/MM/DD/<64 hex>[.zst]`, UTC — a day, month, or year of
//! evidence is a directory copy, no index walk. The day comes from the
//! catalog row's `created_at` (first storage wins: a re-encountered hash
//! dedups into its original day). The former `<2 hex>/<62 hex>` shard
//! layout is not migrated: pre-cutover rows surface
//! [`Error::ArtifactFileMissing`] on read — orphaned by ruling.
//!
//! Crash safety: write to temp → verify hash → atomically publish (rename) →
//! commit the DB reference. An interruption before the DB commit leaves an
//! orphan file (tolerated; GC is out of scope). An interruption mid-temp-file
//! leaves a temp file (tolerated, ignored by reads). A catalog row whose file
//! went missing surfaces as [`Error::ArtifactFileMissing`] on read, never as
//! silent corruption.

use crate::evidence::digest32;
use crate::evidence::error::{Error, Result};
use crate::evidence::observation::{ArtifactMeta, Compression};
use rusqlite::{Connection, OptionalExtension};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Artifact backend seam. v1: filesystem only.
pub trait ArtifactStore: Send + Sync {
    /// Store content (deduplicated by hash); returns the catalog entry.
    fn put(&self, content: &[u8], content_type: &str) -> Result<ArtifactMeta>;
    /// Read artifact content back (decompressed).
    fn get(&self, hash: &[u8; 32]) -> Result<Option<Vec<u8>>>;
    /// Catalog entry without reading content.
    fn meta(&self, hash: &[u8; 32]) -> Result<Option<ArtifactMeta>>;
}

/// Filesystem backend: `<root>/<2 hex>/<62 hex>` content files, catalog rows
/// in SQLite. The DB connection is shared with the owning [`Store`](super::Store).
pub struct FsArtifactStore {
    root: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

/// The capture-day directory for a catalog `created_at` (nanos since the
/// epoch), UTC: `YYYY/MM/DD`.
fn day_dir(created_at_nanos: i64) -> PathBuf {
    let secs = created_at_nanos.div_euclid(1_000_000_000);
    let date = chrono::DateTime::from_timestamp(secs, 0).unwrap_or(chrono::DateTime::UNIX_EPOCH);
    PathBuf::from(date.format("%Y/%m/%d").to_string())
}

impl FsArtifactStore {
    pub fn new(root: PathBuf, conn: Arc<Mutex<Connection>>) -> Self {
        Self { root, conn }
    }

    fn path_for(&self, hash: &[u8; 32], compression: Compression, created_at: i64) -> PathBuf {
        let hexed = crate::evidence::key::hex(hash);
        let mut p = self.root.join(day_dir(created_at));
        p.push(match compression {
            Compression::Zstd => format!("{hexed}.zst"),
            Compression::None => hexed,
        });
        p
    }

    /// Publish content to its final path. Crash-safe: temp file → verify →
    /// atomic rename. `final_path` is the caller's derived day-shard path.
    fn publish_file(
        &self,
        hash: &[u8; 32],
        content: &[u8],
        compression: Compression,
        final_path: &Path,
    ) -> Result<()> {
        if final_path.exists() {
            return Ok(());
        }
        let tmp_dir = self.root.join("tmp");
        std::fs::create_dir_all(&tmp_dir)?;
        let tmp = tmp_dir.join(format!("put.{}.{}", std::process::id(), nanos()));
        // 1. write compressed payload to temp
        let payload: std::borrow::Cow<[u8]> = match compression {
            Compression::Zstd => {
                zstd::stream::encode_all(content, 3).map(std::borrow::Cow::Owned)?
            }
            Compression::None => std::borrow::Cow::Borrowed(content),
        };
        std::fs::write(&tmp, &payload)?;
        // 2. verify: read back, decompress, hash must equal the identity
        let readback = std::fs::read(&tmp)?;
        let verified = match compression {
            Compression::Zstd => zstd::stream::decode_all(&readback[..])?,
            Compression::None => readback,
        };
        let digest: [u8; 32] = digest32(&verified);
        if &digest != hash {
            let _ = std::fs::remove_file(&tmp);
            return Err(Error::ArtifactHashMismatch {
                expected: crate::evidence::key::hex(hash),
            });
        }
        // 3. atomically publish (same filesystem)
        if let Some(parent) = final_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        match std::fs::rename(&tmp, final_path) {
            Ok(()) => Ok(()),
            // Lost a race with a concurrent publish of the same content.
            Err(_) if final_path.exists() => {
                let _ = std::fs::remove_file(&tmp);
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// The catalog row with its `created_at` (nanos) - the day the content
    /// was first stored. Writer and reader derive the path from the row,
    /// never from the clock at hand.
    fn catalog_entry(&self, hash: &[u8; 32]) -> Result<Option<(ArtifactMeta, i64)>> {
        let conn = self.conn.lock().expect("artifact catalog mutex");
        catalog_entry_impl(&conn, hash)
    }

    /// Test/inspection helper: the artifacts root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }
}

fn nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

impl ArtifactStore for FsArtifactStore {
    fn put(&self, content: &[u8], content_type: &str) -> Result<ArtifactMeta> {
        let hash: [u8; 32] = digest32(content);
        // Dedup: catalog row present AND file on disk → done. The row's
        // created_at names the day the content was FIRST stored - a
        // re-encounter never moves it.
        if let Some((existing, created_at)) = self.catalog_entry(&hash)? {
            let path = self.path_for(&hash, existing.compression, created_at);
            if path.exists() {
                return Ok(existing);
            }
            // Catalog row without file: re-publish under the row's day.
            self.publish_file(&hash, content, existing.compression, &path)?;
            return Ok(existing);
        }
        let compression = Compression::Zstd;
        let created_at = nanos() as i64;
        let path = self.path_for(&hash, compression, created_at);
        self.publish_file(&hash, content, compression, &path)?;
        // 4. commit DB reference (the same created_at the path derives from)
        let conn = self.conn.lock().expect("artifact catalog mutex");
        conn.execute(
            "INSERT OR IGNORE INTO artifacts (hash, size_uncompressed, compression, content_type, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                hash.as_slice(),
                content.len() as i64,
                compression.as_str(),
                content_type,
                created_at
            ],
        )?;
        drop(conn);
        Ok(self.catalog_entry(&hash)?.expect("row inserted above").0)
    }

    fn get(&self, hash: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        let Some((meta, created_at)) = self.catalog_entry(hash)? else {
            return Ok(None);
        };
        let path = self.path_for(hash, meta.compression, created_at);
        if !path.exists() {
            return Err(Error::ArtifactFileMissing(crate::evidence::key::hex(hash)));
        }
        let raw = std::fs::read(&path)?;
        let content = match meta.compression {
            Compression::Zstd => zstd::stream::decode_all(&raw[..])?,
            Compression::None => raw,
        };
        Ok(Some(content))
    }

    fn meta(&self, hash: &[u8; 32]) -> Result<Option<ArtifactMeta>> {
        Ok(self.catalog_entry(hash)?.map(|(meta, _)| meta))
    }
}

/// The catalog row with its `created_at` (nanos) - the day the content was
/// first stored. The path derives from it, so writer and reader share one
/// source of truth: the row, never the clock at read time.
fn catalog_entry_impl(conn: &Connection, hash: &[u8; 32]) -> Result<Option<(ArtifactMeta, i64)>> {
    let row: Option<(Vec<u8>, i64, String, String, i64)> = conn
        .query_row(
            "SELECT hash, size_uncompressed, compression, content_type, created_at
             FROM artifacts WHERE hash = ?1",
            rusqlite::params![hash.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    Ok(
        row.map(|(hash, size, compression, content_type, created_at)| {
            let mut h = [0u8; 32];
            h.copy_from_slice(&hash);
            (
                ArtifactMeta {
                    hash: h,
                    size_uncompressed: size as u64,
                    compression: Compression::from_str(&compression)
                        .ok_or_else(|| Error::ArtifactUnknownCompression(compression.clone()))
                        .expect("stored artifact with unknown compression"),
                    content_type,
                },
                created_at,
            )
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::schema;

    fn setup() -> (tempfile::TempDir, FsArtifactStore) {
        let dir = tempfile::tempdir().unwrap();
        let conn = Connection::open(dir.path().join("evidence.db")).unwrap();
        schema::migrate(&conn).unwrap();
        let store = FsArtifactStore::new(dir.path().join("artifacts"), Arc::new(Mutex::new(conn)));
        (dir, store)
    }

    #[test]
    fn identical_content_stores_exactly_one_artifact() {
        let (_dir, store) = setup();
        let content = b"same bytes".repeat(100);
        let a = store.put(&content, "text/html").unwrap();
        let b = store.put(&content, "text/html").unwrap();
        assert_eq!(a.hash, b.hash);
        let hexed = crate::evidence::key::hex(&a.hash);
        // One content file on disk for this hash, under its capture day.
        let day = chrono::Utc::now().format("%Y/%m/%d").to_string();
        let shard = store.root().join(&day);
        let entries: Vec<_> = std::fs::read_dir(shard)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().starts_with(&hexed))
            .collect();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn artifact_lands_under_its_utc_day_not_a_hash_shard() {
        // Ruled 2026-12-02: <root>/YYYY/MM/DD/<hash>.zst, UTC - a day of
        // evidence is a directory copy for backup/archive. The hash-prefix
        // shard layout is gone (pre-cutover rows orphaned by ruling).
        let (_dir, store) = setup();
        let meta = store.put(b"day-sharded evidence", "text/plain").unwrap();
        let hexed = crate::evidence::key::hex(&meta.hash);
        let day = chrono::Utc::now()
            .date_naive()
            .format("%Y/%m/%d")
            .to_string();
        let file = store.root().join(&day).join(format!("{hexed}.zst"));
        assert!(file.exists(), "expected {}", file.display());
        assert_eq!(
            store.get(&meta.hash).unwrap().unwrap(),
            b"day-sharded evidence"
        );
        // No 2-hex shard dirs anywhere: only the YYYY tree + tmp.
        let tops: Vec<String> = std::fs::read_dir(store.root())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            tops.iter().all(|d| d == "tmp"
                || d.parse::<i32>()
                    .map(|y| (2000..3000).contains(&y))
                    .unwrap_or(false)),
            "no hash-prefix shards among {tops:?}"
        );
    }

    #[test]
    fn round_trip_through_compression() {
        let (_dir, store) = setup();
        let content: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let meta = store.put(&content, "application/octet-stream").unwrap();
        assert_eq!(meta.size_uncompressed, content.len() as u64);
        assert_eq!(meta.compression, Compression::Zstd);
        assert_eq!(meta.content_type, "application/octet-stream");
        assert_eq!(store.get(&meta.hash).unwrap().unwrap(), content);
    }

    #[test]
    fn interrupted_write_leaves_orphan_but_store_stays_consistent() {
        let (dir, store) = setup();
        let content = b"orphan simulation";
        let meta = store.put(content, "text/plain").unwrap();
        // Simulate a crash after file publish, before catalog commit, for a
        // *different* content: an orphan file in the tree.
        let orphan = dir.path().join("artifacts").join("de").join("deadbeef");
        std::fs::create_dir_all(orphan.parent().unwrap()).unwrap();
        std::fs::write(&orphan, b"orphaned junk").unwrap();
        // Store still reads existing artifacts fine and puts new ones.
        assert_eq!(store.get(&meta.hash).unwrap().unwrap(), content);
        let other = store.put(b"other content", "text/plain").unwrap();
        assert_ne!(other.hash, meta.hash);
        // Catalog row without file → honest error, not silent corruption.
        let (_, created_at) = store.catalog_entry(&meta.hash).unwrap().unwrap();
        std::fs::remove_file(store.path_for(&meta.hash, meta.compression, created_at)).unwrap();
        match store.get(&meta.hash) {
            Err(Error::ArtifactFileMissing(h)) => assert_eq!(h, meta.hex()),
            other => panic!("expected ArtifactFileMissing, got {other:?}"),
        }
    }

    #[test]
    fn catalog_row_without_file_republishes_on_next_put() {
        let (_dir, store) = setup();
        let content = b"republish me".repeat(10);
        let meta = store.put(&content, "text/plain").unwrap();
        let (_, created_at) = store.catalog_entry(&meta.hash).unwrap().unwrap();
        std::fs::remove_file(store.path_for(&meta.hash, meta.compression, created_at)).unwrap();
        // Same content again: catalog hit, file missing → re-publish.
        let again = store.put(&content, "text/plain").unwrap();
        assert_eq!(again.hash, meta.hash);
        assert_eq!(store.get(&meta.hash).unwrap().unwrap(), content);
    }

    #[test]
    fn missing_content_returns_none() {
        let (_dir, store) = setup();
        assert!(store.get(&[7u8; 32]).unwrap().is_none());
    }
}
