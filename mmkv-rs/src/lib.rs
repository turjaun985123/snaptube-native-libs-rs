//! # mmkv — a pure-Rust port of the MMKV on-disk format
//!
//! Reverse-engineered from `libmmkv.so` (Tencent MMKV **v1.3.14**, as
//! shipped inside the SnapTube APK) and reimplemented from the recovered
//! format — no native code, no `unsafe`, no dependencies.
//! `#![forbid(unsafe_code)]` is in force for the whole crate.
//!
//! ## The format (see README.md for the evidence per field)
//!
//! A store is a pair of files: `<id>` and `<id>.crc`.
//!
//! Data file:
//! ```text
//! [u32 LE actual_size][entry][entry]...[unused tail]
//! entry  := varint32 total_len, key_field, value_field
//! key_field   := varint32 key_len,   key bytes (UTF-8)
//! value_field := varint32 value_len, value payload bytes
//! total_len   := len(key_field) + len(value_field)
//! ```
//! The log is append-only: setting a key appends a new entry, removing
//! a single key appends an entry with an *empty* value payload (a
//! tombstone — binary-evidenced, see README §3.3), and loading
//! replays the log with later entries winning and empty payloads
//! deleting. Removing *several* keys at once instead erases them in
//! memory and rewrites the whole file from the live map, exactly as
//! the native `removeValuesForKeys` does.
//!
//! Value payloads (MiniPB coding):
//! `bool` = varint32 0/1, `i32` = varint32, `i64` = varint64,
//! `f32` = 4 little-endian bytes, `f64` = 8 little-endian bytes,
//! `String` = raw UTF-8 bytes, bytes = raw bytes.
//!
//! Meta file (`.crc`): CRC-32 digest of the valid data region, meta
//! version, sequence, actual size, AES IV, flags and a last-confirmed
//! size/CRC pair — see [`meta::MetaInfo`].
//!
//! ## Encryption verdict
//!
//! This build of the native library **does** contain AES support
//! (OpenSSL ARMv8 AES routines, `reKey` / `cryptKey` /
//! `checkReSetCryptKey` exports), and this port implements it:
//! **AES-128 in CFB-128 mode** (see [`aes`] for the binary evidence),
//! key = the raw `cryptKey` bytes truncated / zero-padded to 16,
//! IV = the 16 bytes at meta offset 12. Open an encrypted store with
//! [`Mmkv::open_with_crypt_key`]; opening one *without* a key fails
//! with [`Error::EncryptedStore`], and a wrong key is caught by the
//! plaintext replay guard as [`Error::WrongCryptKey`].

#![forbid(unsafe_code)]

pub mod aes;
pub mod crc32;
pub mod meta;
pub mod pb;

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub use meta::MetaInfo;

/// Size of the data-file header: one little-endian u32 actual size.
pub const HEADER_SIZE: usize = 4;

/// What to do when the on-disk bytes fail validation on open.
/// Mirrors the Java `MMKVRecoverStrategic` enum found in the dex
/// (`OnErrorDiscard`, `OnErrorRecover`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovery {
    /// Fail with an error (the default).
    Strict,
    /// Keep the longest valid prefix of the entry log, truncate the
    /// rest, and continue (`OnErrorRecover`-like).
    Recover,
    /// Throw the store's contents away and start empty
    /// (`OnErrorDiscard`-like).
    Discard,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// The bytes on disk do not follow the recovered format.
    Malformed(&'static str),
    /// CRC-32 of the valid data region does not match the meta file:
    /// `expected` is the digest stored in `.crc`, `actual` is computed.
    CrcMismatch { expected: u32, actual: u32 },
    /// The store records an AES IV in its meta file but was opened
    /// without a crypt key. Use `Mmkv::open_with_crypt_key`.
    EncryptedStore,
    /// A crypt key was supplied but the decrypted region does not
    /// parse as an entry log. CFB has no integrity of its own and
    /// the meta CRC covers the *ciphertext*, so a wrong key passes
    /// the CRC check; this strict-replay failure is the guard that
    /// catches it (a genuinely corrupt store opened with the right
    /// key under `Recovery::Strict` surfaces the same way — use
    /// `Recovery::Recover` for that case).
    WrongCryptKey,
    /// A stored payload cannot be decoded as the requested type.
    TypeMismatch { key: String, expected: &'static str },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::Malformed(msg) => write!(f, "malformed mmkv data: {msg}"),
            Error::CrcMismatch { expected, actual } => {
                write!(f, "crc mismatch: meta stores {expected:#010x}, data computes {actual:#010x}")
            }
            Error::EncryptedStore => {
                write!(f, "store is encrypted (non-zero IV in meta file); open it with a crypt key")
            }
            Error::WrongCryptKey => {
                write!(f, "decrypted store does not parse; wrong crypt key (or corrupt store)")
            }
            Error::TypeMismatch { key, expected } => {
                write!(f, "value for key {key:?} is not a {expected}")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Encode one log entry (framing only; payload already encoded).
fn encode_entry(key: &str, payload: &[u8]) -> Vec<u8> {
    let key_len = key.len();
    let val_len = payload.len();
    let total = pb::varint32_size(key_len as u32)
        + key_len
        + pb::varint32_size(val_len as u32)
        + val_len;
    let mut out = Vec::with_capacity(pb::varint32_size(total as u32) + total);
    pb::write_varint32(&mut out, total as u32);
    pb::write_varint32(&mut out, key_len as u32);
    out.extend_from_slice(key.as_bytes());
    pb::write_varint32(&mut out, val_len as u32);
    out.extend_from_slice(payload);
    out
}

/// Replay the entry log. Returns the map and the number of bytes
/// consumed; stops (without error in recover mode) at the first
/// malformed entry.
fn replay(region: &[u8], strict: bool) -> Result<(BTreeMap<String, Vec<u8>>, usize)> {
    let mut map = BTreeMap::new();
    let mut r = pb::Reader::new(region);
    while !r.is_empty() {
        let start = r.position();
        let entry_len = match r.read_varint32() {
            Ok(v) => v as usize,
            Err(e) => {
                if strict {
                    return Err(e);
                }
                return Ok((map, start));
            }
        };
        let entry = match r.read_bytes(entry_len) {
            Ok(b) => b,
            Err(e) => {
                if strict {
                    return Err(e);
                }
                return Ok((map, start));
            }
        };
        let mut er = pb::Reader::new(entry);
        let parsed = (|| -> Result<(String, Vec<u8>)> {
            let key_bytes = er.read_length_delimited()?;
            let key = String::from_utf8(key_bytes.to_vec())
                .map_err(|_| Error::Malformed("key is not valid UTF-8"))?;
            let value = er.read_length_delimited()?;
            if !er.is_empty() {
                return Err(Error::Malformed("trailing bytes inside entry"));
            }
            Ok((key, value.to_vec()))
        })();
        match parsed {
            Ok((key, value)) => {
                if value.is_empty() {
                    map.remove(&key);
                } else {
                    map.insert(key, value);
                }
            }
            Err(e) => {
                if strict {
                    return Err(e);
                }
                return Ok((map, start));
            }
        }
    }
    Ok((map, r.position()))
}

/// An open MMKV store. Mirrors the Java `com.tencent.mmkv.MMKV`
/// instance API for the core types.
/// Generate a fresh 16-byte IV. The binary fills its IV buffer with
/// four `rand()` words seeded by `time()` (ELF `0x5fbe4`) — a weak
/// generator this port deliberately does not copy. Here the seed is
/// the system clock nanoseconds mixed with the pid and a process-wide
/// counter, expanded with xorshift64*; uniqueness (what CFB needs
/// from an IV under one key) is the goal, and the all-zero vector is
/// avoided because zero is this format's "plaintext" marker.
fn generate_iv() -> [u8; 16] {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut state = nanos
        ^ (u64::from(std::process::id()) << 32)
        ^ COUNTER.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed)
        ^ 0xA076_1D64_78BD_642F;
    let mut iv = [0u8; 16];
    for chunk in iv.chunks_mut(8) {
        // xorshift64*
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let out = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        chunk.copy_from_slice(&out.to_le_bytes()[..chunk.len()]);
    }
    if iv.iter().all(|&b| b == 0) {
        iv[0] = 1;
    }
    iv
}

#[derive(Debug)]
pub struct Mmkv {
    mmap_id: String,
    data_path: PathBuf,
    meta_path: PathBuf,
    file: File,
    /// Mirror of the valid data region (bytes after the header), kept
    /// so CRCs and appends are O(1)-ish and never re-read the file.
    /// Always the **plaintext** region: for an encrypted store the
    /// bytes on disk are its AES-CFB-128 transform under `meta.iv`
    /// (see `disk_region`).
    region: Vec<u8>,
    map: BTreeMap<String, Vec<u8>>,
    meta: MetaInfo,
    /// The `cryptKey` string this store was opened / re-keyed with,
    /// if any (Java `cryptKey()`).
    crypt_key_str: Option<String>,
    /// The 16-byte AES key derived from `crypt_key_str`
    /// (truncated / zero-padded, as the binary's crypter does).
    aes_key: Option<[u8; 16]>,
}

impl Mmkv {
    /// Open (creating if needed) the store `id` inside `dir`:
    /// data file `dir/<id>`, meta file `dir/<id>.crc`.
    /// This is the `mmkvWithID` / `getMMKVWithID` entry point.
    pub fn open(dir: &Path, id: &str) -> Result<Mmkv> {
        Self::open_with_recovery(dir, id, Recovery::Strict)
    }

    pub fn open_with_recovery(dir: &Path, id: &str, recovery: Recovery) -> Result<Mmkv> {
        Self::open_inner(dir, id, recovery, None)
    }

    /// Open a store with a `cryptKey` (Java
    /// `mmkvWithID(id, mode, cryptKey)`). If the store is encrypted,
    /// the key decrypts it; if it is still plaintext, encryption is
    /// adopted — a fresh IV is generated and the file is rewritten
    /// encrypted, mirroring what the native side does when a store
    /// is created/opened under a key. An empty key string is treated
    /// as no key by the native API and is rejected here instead:
    /// pass `None`-equivalent by using `open`.
    pub fn open_with_crypt_key(dir: &Path, id: &str, crypt_key: &str) -> Result<Mmkv> {
        Self::open_with_crypt_key_and_recovery(dir, id, crypt_key, Recovery::Strict)
    }

    pub fn open_with_crypt_key_and_recovery(
        dir: &Path,
        id: &str,
        crypt_key: &str,
        recovery: Recovery,
    ) -> Result<Mmkv> {
        if crypt_key.is_empty() {
            return Err(Error::Malformed("crypt key must not be empty"));
        }
        Self::open_inner(dir, id, recovery, Some(crypt_key.to_string()))
    }

    fn open_inner(
        dir: &Path,
        id: &str,
        recovery: Recovery,
        crypt_key: Option<String>,
    ) -> Result<Mmkv> {
        std::fs::create_dir_all(dir)?;
        let data_path = dir.join(id);
        let mut meta_os = data_path.clone().into_os_string();
        meta_os.push(".crc");
        let meta_path = PathBuf::from(meta_os);
        Self::open_paths(id.to_string(), data_path, meta_path, recovery, crypt_key)
    }

    /// The default store (`getDefaultMMKV`): id `mmkv.default` —
    /// that exact string appears in the binary.
    pub fn default_instance(dir: &Path) -> Result<Mmkv> {
        Self::open(dir, "mmkv.default")
    }

    fn open_paths(
        mmap_id: String,
        data_path: PathBuf,
        meta_path: PathBuf,
        recovery: Recovery,
        crypt_key: Option<String>,
    ) -> Result<Mmkv> {
        let aes_key = crypt_key.as_deref().map(aes::crypt_key_bytes);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&data_path)?;

        let mut raw = Vec::new();
        file.seek(SeekFrom::Start(0))?;
        file.read_to_end(&mut raw)?;

        let meta_disk: Option<MetaInfo> = match std::fs::read(&meta_path) {
            Ok(bytes) => match MetaInfo::decode(&bytes) {
                Ok(m) => Some(m),
                Err(_) => None,
            },
            Err(_) => None,
        };

        // Fresh file: just the zero header, no meta yet.
        if raw.len() < HEADER_SIZE {
            if recovery == Recovery::Strict && !raw.is_empty() {
                return Err(Error::Malformed("data file shorter than the 4-byte header"));
            }
            let mut meta = MetaInfo::default();
            if aes_key.is_some() {
                // A brand-new store created under a key starts
                // encrypted, with a fresh IV.
                meta.iv = generate_iv();
            }
            let mut store = Mmkv {
                mmap_id,
                data_path,
                meta_path,
                file,
                region: Vec::new(),
                map: BTreeMap::new(),
                meta,
                crypt_key_str: crypt_key,
                aes_key,
            };
            store.rewrite_file()?;
            return Ok(store);
        }

        let header_size = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;

        let encrypted = meta_disk.as_ref().map(MetaInfo::has_iv).unwrap_or(false);
        if encrypted && aes_key.is_none() {
            return Err(Error::EncryptedStore);
        }

        // The meta file is authoritative for the actual size when it
        // exists ("oldStyleActualSize %u not equal to meta actual size"
        // in the binary's logs); otherwise fall back to the header.
        let claimed = match &meta_disk {
            Some(m) => m.actual_size as usize,
            None => header_size,
        };
        let available = raw.len() - HEADER_SIZE;
        let effective = claimed.min(available);
        let region_slice = &raw[HEADER_SIZE..HEADER_SIZE + effective];

        if let Some(m) = &meta_disk {
            let digest = crc32::crc32(region_slice);
            if digest != m.crc_digest {
                match recovery {
                    Recovery::Strict => {
                        return Err(Error::CrcMismatch {
                            expected: m.crc_digest,
                            actual: digest,
                        });
                    }
                    Recovery::Discard => {
                        // Start empty, but stay in the store's
                        // encryption state: an encrypted store opened
                        // with its key keeps that key and its IV.
                        let mut meta = MetaInfo::default();
                        if aes_key.is_some() {
                            meta.iv = m.iv;
                        }
                        let mut store = Mmkv {
                            mmap_id,
                            data_path,
                            meta_path,
                            file,
                            region: Vec::new(),
                            map: BTreeMap::new(),
                            meta,
                            crypt_key_str: crypt_key,
                            aes_key,
                        };
                        store.rewrite_file()?;
                        return Ok(store);
                    }
                    Recovery::Recover => {
                        // Fall through: replay stops at the first bad
                        // entry and the store is truncated to it below.
                    }
                }
            }
        }

        // The CRC above covers the bytes as stored — for an
        // encrypted store that is the ciphertext, exactly as the
        // binary's `checkFileCRCValid` computes it over the mmap'd
        // file. Decryption happens only now, on the valid region.
        let mut plain_region = region_slice.to_vec();
        if encrypted {
            if let (Some(k), Some(m)) = (&aes_key, &meta_disk) {
                aes::cfb128_decrypt(k, &m.iv, &mut plain_region);
            }
        }

        let strict = recovery == Recovery::Strict;
        let (map, consumed) = match replay(&plain_region, strict) {
            Ok(v) => v,
            Err(e) => {
                if strict && encrypted {
                    // The ciphertext CRC passed, so unparseable
                    // plaintext means the key is (almost surely)
                    // wrong — CFB itself cannot tell us.
                    return Err(Error::WrongCryptKey);
                }
                return Err(e);
            }
        };
        let truncated = consumed != effective;

        let mut meta = meta_disk.unwrap_or_default();
        meta.version = meta::META_VERSION;
        let adopt_encryption = aes_key.is_some() && !encrypted;
        if adopt_encryption {
            // Plaintext store opened under a key: take on encryption
            // with a fresh IV; the rewrite below persists it.
            meta.iv = generate_iv();
        }
        let mut store = Mmkv {
            mmap_id,
            data_path,
            meta_path,
            file,
            region: plain_region[..consumed].to_vec(),
            map,
            meta,
            crypt_key_str: crypt_key,
            aes_key,
        };
        if truncated || recovery == Recovery::Recover || adopt_encryption {
            // Persist the recovered prefix so the next open is clean.
            store.meta.sequence = store.meta.sequence.wrapping_add(1);
            store.rewrite_file()?;
        } else {
            store.refresh_meta();
            store.write_meta()?;
        }
        Ok(store)
    }

    // -- internal persistence helpers ---------------------------------

    /// The region as it belongs on disk: the plaintext region
    /// itself, or its AES-CFB-128 transform under the meta IV when
    /// this store is encrypted. The meta CRC is computed over these
    /// bytes (the binary CRCs the mmap'd — i.e. stored — bytes).
    fn disk_region(&self) -> Vec<u8> {
        let mut out = self.region.clone();
        if let Some(k) = &self.aes_key {
            aes::cfb128_encrypt(k, &self.meta.iv, &mut out);
        }
        out
    }

    fn refresh_meta(&mut self) {
        self.meta.crc_digest = crc32::crc32(&self.disk_region());
        self.meta.actual_size = self.region.len() as u32;
        self.meta.last_actual_size = self.region.len() as u32;
        self.meta.last_crc_digest = self.meta.crc_digest;
    }

    fn write_meta(&mut self) -> Result<()> {
        let bytes = self.meta.encode();
        std::fs::write(&self.meta_path, bytes)?;
        Ok(())
    }

    /// Rewrite the whole data file from the in-memory region
    /// (creation, recovery, clear and compaction all funnel here —
    /// the native side calls this a "full write-back").
    fn rewrite_file(&mut self) -> Result<()> {
        let disk = self.disk_region();
        self.file.seek(SeekFrom::Start(0))?;
        self.file
            .write_all(&(self.region.len() as u32).to_le_bytes())?;
        self.file.write_all(&disk)?;
        self.file.set_len((HEADER_SIZE + self.region.len()) as u64)?;
        self.file.sync_all()?;
        self.refresh_meta();
        self.write_meta()?;
        Ok(())
    }

    fn append(&mut self, key: &str, payload: &[u8]) -> Result<()> {
        let entry = encode_entry(key, payload);
        // On disk the entry is the continuation of the region's CFB
        // stream: run the stream over the existing plaintext first
        // (discarding the output) so the appended bytes land at the
        // right stream position, exactly as the binary's crypter
        // state carries across appends within a session.
        let disk_entry = match &self.aes_key {
            Some(k) => {
                let mut stream = aes::Cfb128::new(k, &self.meta.iv);
                let mut scratch = self.region.clone();
                stream.encrypt(&mut scratch);
                let mut enc = entry.clone();
                stream.encrypt(&mut enc);
                enc
            }
            None => entry.clone(),
        };
        let offset = (HEADER_SIZE + self.region.len()) as u64;
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(&disk_entry)?;
        self.region.extend_from_slice(&entry);
        // Keep the header current on every mutation.
        self.file.seek(SeekFrom::Start(0))?;
        self.file
            .write_all(&(self.region.len() as u32).to_le_bytes())?;
        self.file.sync_all()?;
        self.refresh_meta();
        self.write_meta()?;
        if payload.is_empty() {
            self.map.remove(key);
        } else {
            self.map.insert(key.to_string(), payload.to_vec());
        }
        Ok(())
    }

    // -- identity / sizes (Java: mmapID, totalSize, actualSize) -------

    pub fn mmap_id(&self) -> &str {
        &self.mmap_id
    }

    pub fn data_path(&self) -> &Path {
        &self.data_path
    }

    pub fn meta_path(&self) -> &Path {
        &self.meta_path
    }

    /// File size on disk, header included (`totalSize` in Java).
    pub fn total_size(&self) -> usize {
        HEADER_SIZE + self.region.len()
    }

    /// Valid bytes after the header (`actualSize` in Java).
    pub fn actual_size(&self) -> usize {
        self.region.len()
    }

    pub fn meta_info(&self) -> &MetaInfo {
        &self.meta
    }

    // -- writes (Java: encode*) ----------------------------------------

    pub fn set_bool(&mut self, key: &str, value: bool) -> Result<()> {
        let mut payload = Vec::with_capacity(1);
        pb::write_varint32(&mut payload, u32::from(value));
        self.append(key, &payload)
    }

    pub fn set_i32(&mut self, key: &str, value: i32) -> Result<()> {
        let mut payload = Vec::new();
        pb::write_varint32(&mut payload, value as u32);
        self.append(key, &payload)
    }

    pub fn set_i64(&mut self, key: &str, value: i64) -> Result<()> {
        let mut payload = Vec::new();
        pb::write_varint64(&mut payload, value as u64);
        self.append(key, &payload)
    }

    /// Java has no distinct `encodeUInt` on the MMKV class surface
    /// used by apps; provided for completeness.
    pub fn set_u64(&mut self, key: &str, value: u64) -> Result<()> {
        let mut payload = Vec::new();
        pb::write_varint64(&mut payload, value);
        self.append(key, &payload)
    }

    pub fn set_f32(&mut self, key: &str, value: f32) -> Result<()> {
        self.append(key, &value.to_le_bytes())
    }

    pub fn set_f64(&mut self, key: &str, value: f64) -> Result<()> {
        self.append(key, &value.to_le_bytes())
    }

    pub fn set_string(&mut self, key: &str, value: &str) -> Result<()> {
        if value.is_empty() {
            // An empty payload is the deletion marker on disk; refuse
            // to silently turn a set into a remove.
            return self.remove(key);
        }
        self.append(key, value.as_bytes())
    }

    pub fn set_bytes(&mut self, key: &str, value: &[u8]) -> Result<()> {
        if value.is_empty() {
            return self.remove(key);
        }
        self.append(key, value)
    }

    // -- reads (Java: decode*) ------------------------------------------
    // Like the Java API, typed getters take a default and return it
    // when the key is absent; a payload of the wrong shape is also
    // reported through `decode_*_checked` below.

    fn payload(&self, key: &str) -> Option<&[u8]> {
        self.map.get(key).map(Vec::as_slice)
    }

    pub fn get_bool(&self, key: &str, default: bool) -> bool {
        self.decode_bool(key).ok().flatten().unwrap_or(default)
    }

    pub fn decode_bool(&self, key: &str) -> Result<Option<bool>> {
        match self.payload(key) {
            None => Ok(None),
            Some(p) => {
                let mut r = pb::Reader::new(p);
                let v = r.read_varint32().map_err(|_| Error::TypeMismatch {
                    key: key.to_string(),
                    expected: "bool",
                })?;
                if !r.is_empty() || v > 1 {
                    return Err(Error::TypeMismatch {
                        key: key.to_string(),
                        expected: "bool",
                    });
                }
                Ok(Some(v == 1))
            }
        }
    }

    pub fn get_i32(&self, key: &str, default: i32) -> i32 {
        self.decode_i32(key).ok().flatten().unwrap_or(default)
    }

    pub fn decode_i32(&self, key: &str) -> Result<Option<i32>> {
        match self.payload(key) {
            None => Ok(None),
            Some(p) => {
                let mut r = pb::Reader::new(p);
                let v = r.read_varint32().map_err(|_| Error::TypeMismatch {
                    key: key.to_string(),
                    expected: "i32",
                })?;
                if !r.is_empty() {
                    return Err(Error::TypeMismatch {
                        key: key.to_string(),
                        expected: "i32",
                    });
                }
                Ok(Some(v as i32))
            }
        }
    }

    pub fn get_i64(&self, key: &str, default: i64) -> i64 {
        self.decode_i64(key).ok().flatten().unwrap_or(default)
    }

    pub fn decode_i64(&self, key: &str) -> Result<Option<i64>> {
        match self.payload(key) {
            None => Ok(None),
            Some(p) => {
                let mut r = pb::Reader::new(p);
                let v = r.read_varint64().map_err(|_| Error::TypeMismatch {
                    key: key.to_string(),
                    expected: "i64",
                })?;
                if !r.is_empty() {
                    return Err(Error::TypeMismatch {
                        key: key.to_string(),
                        expected: "i64",
                    });
                }
                Ok(Some(v as i64))
            }
        }
    }

    pub fn get_f32(&self, key: &str, default: f32) -> f32 {
        self.decode_f32(key).ok().flatten().unwrap_or(default)
    }

    pub fn decode_f32(&self, key: &str) -> Result<Option<f32>> {
        match self.payload(key) {
            None => Ok(None),
            Some(p) if p.len() == 4 => {
                Ok(Some(f32::from_le_bytes(p.try_into().unwrap())))
            }
            Some(_) => Err(Error::TypeMismatch {
                key: key.to_string(),
                expected: "f32",
            }),
        }
    }

    pub fn get_f64(&self, key: &str, default: f64) -> f64 {
        self.decode_f64(key).ok().flatten().unwrap_or(default)
    }

    pub fn decode_f64(&self, key: &str) -> Result<Option<f64>> {
        match self.payload(key) {
            None => Ok(None),
            Some(p) if p.len() == 8 => {
                Ok(Some(f64::from_le_bytes(p.try_into().unwrap())))
            }
            Some(_) => Err(Error::TypeMismatch {
                key: key.to_string(),
                expected: "f64",
            }),
        }
    }

    pub fn get_string(&self, key: &str, default: Option<&str>) -> Option<String> {
        match self.payload(key) {
            None => default.map(str::to_string),
            Some(p) => Some(String::from_utf8_lossy(p).into_owned()),
        }
    }

    pub fn decode_string(&self, key: &str) -> Result<Option<String>> {
        match self.payload(key) {
            None => Ok(None),
            Some(p) => String::from_utf8(p.to_vec()).map(Some).map_err(|_| {
                Error::TypeMismatch {
                    key: key.to_string(),
                    expected: "String (UTF-8)",
                }
            }),
        }
    }

    /// `decodeBytes` in Java: the raw payload, if the key exists.
    pub fn get_bytes(&self, key: &str) -> Option<Vec<u8>> {
        self.map.get(key).cloned()
    }

    /// Java `valueSize`: length of the stored payload for `key`.
    pub fn value_size(&self, key: &str) -> Option<usize> {
        self.map.get(key).map(Vec::len)
    }

    // -- key management -------------------------------------------------

    pub fn contains_key(&self, key: &str) -> bool {
        self.map.contains_key(key)
    }

    /// All live keys, sorted (the native API returns them unordered;
    /// sorting is this port's deterministic choice).
    pub fn all_keys(&self) -> Vec<String> {
        self.map.keys().cloned().collect()
    }

    pub fn count(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Append a tombstone entry for `key` (Java `removeValueForKey`).
    /// Binary-evidenced (README §3.3): the native singular remove
    /// (FUN_00140f68 → FUN_00150460) appends an entry whose value
    /// field is empty via `appendDataWithKey` (FUN_00150864) and only
    /// then erases the in-memory map entry; the loader's map decode
    /// (FUN_00159d18) treats a zero-length value as an erase.
    /// Removing an absent key is a no-op and appends nothing.
    pub fn remove(&mut self, key: &str) -> Result<()> {
        if self.map.contains_key(key) {
            self.append(key, &[])?;
        }
        Ok(())
    }

    /// Java `removeValuesForKeys`. Mirrors the native split traced in
    /// libmmkv.so (README §3.3): a **single** key delegates to the
    /// singular remove (tombstone append, FUN_001432b4's one-element
    /// fast path into FUN_00140f68); **two or more** keys are erased
    /// from the in-memory map only and the file is then rewritten by
    /// a full write-back of the live map (FUN_001432b4 →
    /// `fullWriteback` FUN_0014cd5c), so no tombstone entries are
    /// appended for them — deleted keys are simply absent from the
    /// rewritten log. If none of the keys is present, nothing is
    /// written (the native loop counts actual removals and only
    /// write-backs when at least one key was removed).
    pub fn remove_many(&mut self, keys: &[&str]) -> Result<()> {
        match keys.len() {
            0 => Ok(()),
            1 => self.remove(keys[0]),
            _ => {
                let mut removed_any = false;
                for k in keys {
                    removed_any |= self.map.remove(*k).is_some();
                }
                if removed_any {
                    self.compact()?;
                }
                Ok(())
            }
        }
    }

    /// Java `clearAll`: drop every key and reset the file to just the
    /// header (keeping the allocated pair of files in place).
    pub fn clear_all(&mut self) -> Result<()> {
        self.map.clear();
        self.region.clear();
        self.meta.sequence = self.meta.sequence.wrapping_add(1);
        self.rewrite_file()
    }

    /// Full write-back: rewrite the data file with exactly one entry
    /// per live key, discarding superseded appends (Java `trim`
    /// performs the same kind of compaction when shrinking the file).
    pub fn compact(&mut self) -> Result<()> {
        let mut region = Vec::new();
        for (k, v) in &self.map {
            region.extend_from_slice(&encode_entry(k, v));
        }
        self.region = region;
        self.meta.sequence = self.meta.sequence.wrapping_add(1);
        self.rewrite_file()
    }

    /// Java `sync`: flush the data file and rewrite the meta file.
    pub fn sync(&mut self) -> Result<()> {
        self.file.sync_all()?;
        self.refresh_meta();
        self.write_meta()
    }

    /// Validate the current in-memory region against the meta digest
    /// (over the stored — possibly encrypted — representation).
    pub fn check_crc(&self) -> bool {
        crc32::crc32(&self.disk_region()) == self.meta.crc_digest
    }

    // -- encryption (Java: cryptKey, reKey, isEncryptionEnabled) -------

    /// The crypt key this store is bound to, if any (Java `cryptKey()`).
    pub fn crypt_key(&self) -> Option<&str> {
        self.crypt_key_str.as_deref()
    }

    /// Java `isEncryptionEnabled()`.
    pub fn is_encryption_enabled(&self) -> bool {
        self.aes_key.is_some()
    }

    /// Java `reKey`: re-encrypt the whole store under a new key, or
    /// decrypt it back to plaintext with `None`. A fresh IV is
    /// generated whenever a key is set (the binary likewise writes a
    /// new vector into the meta file on re-key — its IV filler at
    /// ELF `0x5fbe4` draws four `rand()` words; this port uses a
    /// clock/pid-seeded generator instead, see `generate_iv`).
    /// Returns `true`, mirroring the native `reKey` boolean.
    pub fn re_key(&mut self, new_key: Option<&str>) -> Result<bool> {
        match new_key {
            Some(k) if !k.is_empty() => {
                self.aes_key = Some(aes::crypt_key_bytes(k));
                self.crypt_key_str = Some(k.to_string());
                self.meta.iv = generate_iv();
            }
            Some(_) => return Err(Error::Malformed("crypt key must not be empty")),
            None => {
                self.aes_key = None;
                self.crypt_key_str = None;
                self.meta.iv = [0u8; 16];
            }
        }
        self.meta.sequence = self.meta.sequence.wrapping_add(1);
        self.rewrite_file()?;
        Ok(true)
    }

    /// Java `checkReSetCryptKey`: keep the current key if it already
    /// equals `key`, otherwise re-key to it.
    pub fn check_re_set_crypt_key(&mut self, key: &str) -> Result<bool> {
        if self.crypt_key() == Some(key) {
            return Ok(true);
        }
        self.re_key(Some(key))
    }
}

/// The string returned by the native `version()` export in the
/// analysed binary.
pub fn native_version() -> &'static str {
    "1.3.14"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_framing_hand_computed() {
        // key "a", payload [0x01] (bool true):
        //   total = key_field( varint(1) + "a" ) + value_field( varint(1) + 0x01 ) = 4
        //   bytes: 04 | 01 61 | 01 01
        assert_eq!(encode_entry("a", &[1]), vec![0x04, 0x01, b'a', 0x01, 0x01]);
        // key "k", empty payload (tombstone): total = 2 + 1 = 3
        assert_eq!(encode_entry("k", &[]), vec![0x03, 0x01, b'k', 0x00]);
    }

    #[test]
    fn replay_later_wins_and_tombstone_deletes() {
        let mut region = Vec::new();
        region.extend_from_slice(&encode_entry("x", &[1]));
        region.extend_from_slice(&encode_entry("x", &[2]));
        region.extend_from_slice(&encode_entry("y", &[9]));
        region.extend_from_slice(&encode_entry("y", &[]));
        let (map, consumed) = replay(&region, true).unwrap();
        assert_eq!(consumed, region.len());
        assert_eq!(map.get("x"), Some(&vec![2u8]));
        assert!(!map.contains_key("y"));
    }
}
