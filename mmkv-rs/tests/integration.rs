//! Integration tests for the mmkv crate.
//!
//! NOTE (write-only wave): these tests were written alongside the crate
//! but have NOT been executed locally — verification is via GitHub
//! Actions CI only. Status: UNVERIFIED — awaiting CI.

use mmkv::{crc32, Error, Mmkv, Recovery};
use std::path::PathBuf;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mmkv-rs-test-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn round_trip_all_core_types() {
    let dir = temp_dir("types");
    let mut kv = Mmkv::open(&dir, "store").unwrap();
    kv.set_bool("b", true).unwrap();
    kv.set_i32("i32", -123_456).unwrap();
    kv.set_i64("i64", -9_000_000_000_000).unwrap();
    kv.set_f32("f32", 1.5).unwrap();
    kv.set_f64("f64", -2.25e300).unwrap();
    kv.set_string("s", "hello mmkv").unwrap();
    kv.set_bytes("raw", &[0u8, 1, 2, 250, 251]).unwrap();

    assert!(kv.get_bool("b", false));
    assert_eq!(kv.get_i32("i32", 0), -123_456);
    assert_eq!(kv.get_i64("i64", 0), -9_000_000_000_000);
    assert_eq!(kv.get_f32("f32", 0.0), 1.5);
    assert_eq!(kv.get_f64("f64", 0.0), -2.25e300);
    assert_eq!(kv.get_string("s", None).as_deref(), Some("hello mmkv"));
    assert_eq!(kv.get_bytes("raw").unwrap(), vec![0u8, 1, 2, 250, 251]);

    // Defaults for absent keys.
    assert!(!kv.get_bool("nope", false));
    assert_eq!(kv.get_i32("nope", 7), 7);
    assert_eq!(kv.get_string("nope", Some("d")).as_deref(), Some("d"));
    assert!(kv.get_bytes("nope").is_none());
    assert_eq!(kv.count(), 7);
}

#[test]
fn persistence_across_reopen() {
    let dir = temp_dir("persist");
    {
        let mut kv = Mmkv::open(&dir, "store").unwrap();
        kv.set_string("user", "turjaun").unwrap();
        kv.set_i64("score", 42).unwrap();
        kv.sync().unwrap();
    }
    let kv = Mmkv::open(&dir, "store").unwrap();
    assert_eq!(kv.get_string("user", None).as_deref(), Some("turjaun"));
    assert_eq!(kv.get_i64("score", 0), 42);
    assert_eq!(kv.mmap_id(), "store");
    // Both files of the pair exist.
    assert!(dir.join("store").exists());
    assert!(dir.join("store.crc").exists());
}

#[test]
fn append_replay_later_value_wins() {
    let dir = temp_dir("replay");
    {
        let mut kv = Mmkv::open(&dir, "s").unwrap();
        kv.set_i32("k", 1).unwrap();
        kv.set_i32("k", 2).unwrap();
        kv.set_i32("k", 3).unwrap();
        assert_eq!(kv.count(), 1);
    }
    let kv = Mmkv::open(&dir, "s").unwrap();
    assert_eq!(kv.get_i32("k", 0), 3);
    assert_eq!(kv.count(), 1);
    // The log really is append-only: actual size holds all 3 entries.
    assert!(kv.actual_size() > 0);
}

#[test]
fn remove_and_clear() {
    let dir = temp_dir("remove");
    let mut kv = Mmkv::open(&dir, "s").unwrap();
    kv.set_string("a", "1").unwrap();
    kv.set_string("b", "2").unwrap();
    kv.remove("a").unwrap();
    assert!(!kv.contains_key("a"));
    assert!(kv.contains_key("b"));
    drop(kv);

    let mut kv = Mmkv::open(&dir, "s").unwrap();
    assert!(!kv.contains_key("a"));
    kv.clear_all().unwrap();
    assert_eq!(kv.count(), 0);
    assert_eq!(kv.actual_size(), 0);
    drop(kv);

    let kv = Mmkv::open(&dir, "s").unwrap();
    assert!(kv.is_empty());
}

/// Tombstone verdict (README §3.3, binary-evidenced in libmmkv.so):
/// the singular remove appends an entry with an empty value payload.
#[test]
fn remove_appends_tombstone_entry() {
    let dir = temp_dir("tombstone");
    let mut kv = Mmkv::open(&dir, "s").unwrap();
    kv.set_string("a", "1").unwrap();
    kv.remove("a").unwrap();
    assert_eq!(kv.count(), 0);
    drop(kv);

    // File bytes: header(9) | set entry | tombstone entry.
    //   set:       total=4, keylen=1 "a", vallen=1, "1"  -> 04 01 61 01 31
    //   tombstone: total=3, keylen=1 "a", vallen=0       -> 03 01 61 00
    let raw = std::fs::read(dir.join("s")).unwrap();
    assert_eq!(&raw[0..4], &9u32.to_le_bytes());
    assert_eq!(
        &raw[4..],
        &[0x04, 0x01, b'a', 0x01, b'1', 0x03, 0x01, b'a', 0x00]
    );

    // And the tombstone replays as a deletion on reopen.
    let kv = Mmkv::open(&dir, "s").unwrap();
    assert!(!kv.contains_key("a"));
    assert_eq!(kv.count(), 0);
}

/// A hand-built log (not written by this crate) whose last entry for
/// a key has an empty value payload must load with that key deleted —
/// the loader-side tombstone handling traced in FUN_00159d18.
#[test]
fn hand_built_tombstone_log_loads_as_deleted() {
    use mmkv::meta::MetaInfo;
    let dir = temp_dir("handtomb");
    std::fs::create_dir_all(&dir).unwrap();
    // x = "1", then tombstone(x), then y = "2".
    let mut region = Vec::new();
    region.extend_from_slice(&[0x04, 0x01, b'x', 0x01, b'1']);
    region.extend_from_slice(&[0x03, 0x01, b'x', 0x00]);
    region.extend_from_slice(&[0x04, 0x01, b'y', 0x01, b'2']);
    let mut data = (region.len() as u32).to_le_bytes().to_vec();
    data.extend_from_slice(&region);
    std::fs::write(dir.join("s"), &data).unwrap();
    let meta = MetaInfo {
        crc_digest: crc32::crc32(&region),
        actual_size: region.len() as u32,
        ..MetaInfo::default()
    };
    std::fs::write(dir.join("s.crc"), meta.encode()).unwrap();

    let kv = Mmkv::open(&dir, "s").unwrap();
    assert!(!kv.contains_key("x"));
    assert_eq!(kv.get_string("y", None).as_deref(), Some("2"));
    assert_eq!(kv.count(), 1);
}

/// Native `removeValuesForKeys` with >= 2 keys appends NO tombstones:
/// it erases in memory and full-write-backs the live map only.
#[test]
fn remove_many_full_writeback_no_tombstones() {
    let dir = temp_dir("removemany");
    let mut kv = Mmkv::open(&dir, "s").unwrap();
    kv.set_string("a", "1").unwrap();
    kv.set_string("b", "2").unwrap();
    kv.set_string("c", "3").unwrap();
    kv.remove_many(&["a", "b"]).unwrap();
    assert_eq!(kv.count(), 1);
    drop(kv);

    // The rewritten file holds exactly the one live entry for "c":
    //   total=4, keylen=1 "c", vallen=1, "3" -> 04 01 63 01 33
    let raw = std::fs::read(dir.join("s")).unwrap();
    assert_eq!(&raw[0..4], &5u32.to_le_bytes());
    assert_eq!(&raw[4..], &[0x04, 0x01, b'c', 0x01, b'3']);

    let kv = Mmkv::open(&dir, "s").unwrap();
    assert!(!kv.contains_key("a"));
    assert!(!kv.contains_key("b"));
    assert_eq!(kv.get_string("c", None).as_deref(), Some("3"));
}

/// Native `removeValuesForKeys` with exactly one key delegates to the
/// singular remove, i.e. it DOES append a tombstone.
#[test]
fn remove_many_single_key_uses_tombstone() {
    let dir = temp_dir("removemany1");
    let mut kv = Mmkv::open(&dir, "s").unwrap();
    kv.set_string("a", "1").unwrap();
    kv.remove_many(&["a"]).unwrap();
    drop(kv);

    let raw = std::fs::read(dir.join("s")).unwrap();
    assert_eq!(&raw[0..4], &9u32.to_le_bytes());
    assert_eq!(
        &raw[4..],
        &[0x04, 0x01, b'a', 0x01, b'1', 0x03, 0x01, b'a', 0x00]
    );
    let kv = Mmkv::open(&dir, "s").unwrap();
    assert!(!kv.contains_key("a"));
}

#[test]
fn byte_level_format() {
    let dir = temp_dir("bytes");
    let mut kv = Mmkv::open(&dir, "fmt").unwrap();
    kv.set_bool("a", true).unwrap();
    drop(kv);

    let raw = std::fs::read(dir.join("fmt")).unwrap();
    // Header: u32 LE actual size = 5 (one 5-byte entry).
    assert_eq!(&raw[0..4], &5u32.to_le_bytes());
    // Entry: total=4, keylen=1 "a", vallen=1, payload 0x01.
    assert_eq!(&raw[4..9], &[0x04, 0x01, b'a', 0x01, 0x01]);
    assert_eq!(raw.len(), 9);

    // Meta: CRC at offset 0 covers the entry region.
    let meta_raw = std::fs::read(dir.join("fmt.crc")).unwrap();
    let stored_crc = u32::from_le_bytes(meta_raw[0..4].try_into().unwrap());
    assert_eq!(stored_crc, crc32::crc32(&raw[4..9]));
    // Meta actual_size is a u32 at offset 28 (after the IV at 12..28).
    let stored_actual = u32::from_le_bytes(meta_raw[28..32].try_into().unwrap());
    assert_eq!(stored_actual, 5);
}

#[test]
fn crc_corruption_is_detected() {
    let dir = temp_dir("crc");
    {
        let mut kv = Mmkv::open(&dir, "s").unwrap();
        kv.set_string("k", "v").unwrap();
    }
    // Flip a byte inside the valid data region.
    let data_path = dir.join("s");
    let mut raw = std::fs::read(&data_path).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0xFF;
    std::fs::write(&data_path, &raw).unwrap();

    match Mmkv::open(&dir, "s") {
        Err(Error::CrcMismatch { .. }) => {}
        other => panic!("expected CrcMismatch, got {other:?}"),
    }

    // Discard recovery starts empty instead of failing.
    let kv = Mmkv::open_with_recovery(&dir, "s", Recovery::Discard).unwrap();
    assert!(kv.is_empty());
}

#[test]
fn recover_keeps_valid_prefix() {
    let dir = temp_dir("recover");
    {
        let mut kv = Mmkv::open(&dir, "s").unwrap();
        kv.set_string("good", "yes").unwrap();
        kv.set_string("bad", "no").unwrap();
    }
    // Corrupt the tail of the data region (inside the second entry).
    let data_path = dir.join("s");
    let mut raw = std::fs::read(&data_path).unwrap();
    let n = raw.len();
    raw[n - 1] = 0xFF;
    raw[n - 2] = 0xFF;
    std::fs::write(&data_path, &raw).unwrap();

    let kv = Mmkv::open_with_recovery(&dir, "s", Recovery::Recover).unwrap();
    assert_eq!(kv.get_string("good", None).as_deref(), Some("yes"));
}

#[test]
fn encrypted_store_is_rejected() {
    let dir = temp_dir("enc");
    {
        let mut kv = Mmkv::open(&dir, "s").unwrap();
        kv.set_string("k", "v").unwrap();
    }
    // Simulate an encrypted store: write a non-zero IV into the meta
    // file at offset 12 (the vector field, 16 bytes at 12..28).
    let meta_path = dir.join("s.crc");
    let mut meta_raw = std::fs::read(&meta_path).unwrap();
    meta_raw[12] = 1;
    std::fs::write(&meta_path, &meta_raw).unwrap();

    match Mmkv::open(&dir, "s") {
        Err(Error::EncryptedStore) => {}
        other => panic!("expected EncryptedStore, got {other:?}"),
    }
}

#[test]
fn encrypted_store_round_trip() {
    let dir = temp_dir("enc-roundtrip");
    {
        let mut kv = Mmkv::open_with_crypt_key(&dir, "vault", "s3cret-key").unwrap();
        assert!(kv.is_encryption_enabled());
        assert_eq!(kv.crypt_key(), Some("s3cret-key"));
        kv.set_string("user", "turjaun").unwrap();
        kv.set_i64("score", -42).unwrap();
        kv.set_bool("dark", true).unwrap();
        kv.set_bytes("raw", &[9u8, 8, 7, 0, 255]).unwrap();
        kv.sync().unwrap();
    }
    // On disk: meta carries a non-zero IV at offset 12, and the data
    // region is ciphertext (the plaintext key name must not appear).
    let meta_raw = std::fs::read(dir.join("vault.crc")).unwrap();
    assert!(meta_raw[12..28].iter().any(|&b| b != 0), "IV must be recorded");
    let raw = std::fs::read(dir.join("vault")).unwrap();
    assert!(
        !raw.windows(4).any(|w| w == b"user".as_slice()),
        "ciphertext must not contain plaintext keys"
    );
    // Without a key the store is still refused.
    match Mmkv::open(&dir, "vault") {
        Err(Error::EncryptedStore) => {}
        other => panic!("expected EncryptedStore, got {other:?}"),
    }
    // With the same key everything reads back, and appends after
    // reopen continue the same CFB stream correctly.
    let mut kv = Mmkv::open_with_crypt_key(&dir, "vault", "s3cret-key").unwrap();
    assert_eq!(kv.get_string("user", None).as_deref(), Some("turjaun"));
    assert_eq!(kv.get_i64("score", 0), -42);
    assert!(kv.get_bool("dark", false));
    assert_eq!(kv.get_bytes("raw").unwrap(), vec![9u8, 8, 7, 0, 255]);
    kv.set_string("later", "appended after reopen").unwrap();
    drop(kv);
    let kv = Mmkv::open_with_crypt_key(&dir, "vault", "s3cret-key").unwrap();
    assert_eq!(
        kv.get_string("later", None).as_deref(),
        Some("appended after reopen")
    );
    assert_eq!(kv.count(), 5);
    assert!(kv.check_crc());
}

#[test]
fn encrypted_store_wrong_key_is_rejected() {
    let dir = temp_dir("enc-wrongkey");
    {
        let mut kv = Mmkv::open_with_crypt_key(&dir, "vault", "right-key").unwrap();
        for i in 0..8 {
            kv.set_string(&format!("key{i}"), "a value long enough to parse-check")
                .unwrap();
        }
    }
    // The ciphertext CRC passes under any key; the guard is the
    // strict plaintext replay, reported as WrongCryptKey.
    match Mmkv::open_with_crypt_key(&dir, "vault", "wrong-key") {
        Err(Error::WrongCryptKey) => {}
        other => panic!("expected WrongCryptKey, got {other:?}"),
    }
}

#[test]
fn re_key_changes_key_and_can_remove_encryption() {
    let dir = temp_dir("enc-rekey");
    let mut kv = Mmkv::open_with_crypt_key(&dir, "vault", "first-key").unwrap();
    kv.set_string("k", "v").unwrap();
    assert!(kv.re_key(Some("second-key")).unwrap());
    assert_eq!(kv.crypt_key(), Some("second-key"));
    drop(kv);

    match Mmkv::open_with_crypt_key(&dir, "vault", "first-key") {
        Err(Error::WrongCryptKey) => {}
        other => panic!("expected WrongCryptKey after reKey, got {other:?}"),
    }
    let mut kv = Mmkv::open_with_crypt_key(&dir, "vault", "second-key").unwrap();
    assert_eq!(kv.get_string("k", None).as_deref(), Some("v"));

    // Re-key to no key: back to plaintext, openable without a key.
    assert!(kv.re_key(None).unwrap());
    assert!(!kv.is_encryption_enabled());
    drop(kv);
    let kv = Mmkv::open(&dir, "vault").unwrap();
    assert_eq!(kv.get_string("k", None).as_deref(), Some("v"));
    let meta_raw = std::fs::read(dir.join("vault.crc")).unwrap();
    assert!(meta_raw[12..28].iter().all(|&b| b == 0), "IV must be zeroed");
}

#[test]
fn plaintext_store_adopts_encryption_when_opened_with_key() {
    let dir = temp_dir("enc-adopt");
    {
        let mut kv = Mmkv::open(&dir, "s").unwrap();
        kv.set_string("k", "plain").unwrap();
    }
    {
        let kv = Mmkv::open_with_crypt_key(&dir, "s", "adopted-key").unwrap();
        assert!(kv.is_encryption_enabled());
        assert_eq!(kv.get_string("k", None).as_deref(), Some("plain"));
    }
    match Mmkv::open(&dir, "s") {
        Err(Error::EncryptedStore) => {}
        other => panic!("expected EncryptedStore after adoption, got {other:?}"),
    }
    let kv = Mmkv::open_with_crypt_key(&dir, "s", "adopted-key").unwrap();
    assert_eq!(kv.get_string("k", None).as_deref(), Some("plain"));
}

#[test]
fn plaintext_stores_unaffected_by_encryption_support() {
    let dir = temp_dir("enc-plain");
    let mut kv = Mmkv::open(&dir, "plain").unwrap();
    assert!(!kv.is_encryption_enabled());
    assert_eq!(kv.crypt_key(), None);
    kv.set_bool("a", true).unwrap();
    drop(kv);
    // Byte-level plaintext format is unchanged (see byte_level_format):
    // no IV is written for a plaintext store.
    let meta_raw = std::fs::read(dir.join("plain.crc")).unwrap();
    assert!(meta_raw[12..28].iter().all(|&b| b == 0));
    let kv = Mmkv::open(&dir, "plain").unwrap();
    assert!(kv.get_bool("a", false));
}

#[test]
fn type_mismatch_is_reported() {
    let dir = temp_dir("mismatch");
    let mut kv = Mmkv::open(&dir, "s").unwrap();
    kv.set_string("k", "not a number").unwrap();
    assert!(kv.decode_i32("k").is_err());
    // The Java-style getter falls back to the default instead.
    assert_eq!(kv.get_i32("k", -1), -1);
}

#[test]
fn compact_preserves_live_data() {
    let dir = temp_dir("compact");
    let mut kv = Mmkv::open(&dir, "s").unwrap();
    for i in 0..50 {
        kv.set_i32("k", i).unwrap();
    }
    kv.set_string("other", "x").unwrap();
    let before = kv.actual_size();
    kv.compact().unwrap();
    assert!(kv.actual_size() < before);
    assert_eq!(kv.get_i32("k", 0), 49);
    drop(kv);
    let kv = Mmkv::open(&dir, "s").unwrap();
    assert_eq!(kv.get_i32("k", 0), 49);
    assert_eq!(kv.get_string("other", None).as_deref(), Some("x"));
}

#[test]
fn default_instance_uses_mmkv_default_id() {
    let dir = temp_dir("default");
    let kv = Mmkv::default_instance(&dir).unwrap();
    assert_eq!(kv.mmap_id(), "mmkv.default");
    assert!(dir.join("mmkv.default").exists());
}
