//! Behavioural tests for the recovered `libbuffer_pgl.so` semantics.
//!
//! Written for CI (GitHub Actions); not executed locally during the
//! write-only RE/port pass. Each test uses its own unique temp file
//! (zero external dependencies, like the crate itself).

use buffer_pgl::{read_full, Error, MMapBuffer, MemoryBuffer};
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn temp_path(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "buffer_pgl_rs_{}_{}_{}.bin",
        std::process::id(),
        tag,
        n
    ));
    let _ = std::fs::remove_file(&p);
    p
}

fn cleanup(p: &PathBuf) {
    let _ = std::fs::remove_file(p);
}

// ---------- readFull ----------

#[test]
fn read_full_reads_everything() {
    let mut cur = Cursor::new(vec![1u8, 2, 3, 4, 5]);
    let mut buf = [0u8; 5];
    let n = read_full(&mut cur, &mut buf).expect("read_full");
    assert_eq!(n, 5);
    assert_eq!(buf, [1, 2, 3, 4, 5]);
}

#[test]
fn read_full_is_short_at_eof() {
    // The original returns the partial count at EOF instead of failing.
    let mut cur = Cursor::new(vec![9u8, 8]);
    let mut buf = [0u8; 4];
    let n = read_full(&mut cur, &mut buf).expect("read_full");
    assert_eq!(n, 2);
    assert_eq!(buf, [9, 8, 0, 0]);
}

#[test]
fn read_full_zero_length() {
    let mut cur = Cursor::new(Vec::<u8>::new());
    let mut buf: [u8; 0] = [];
    assert_eq!(read_full(&mut cur, &mut buf).expect("read_full"), 0);
}

// ---------- MemoryBuffer ----------

#[test]
fn memory_create_on_missing_file_is_zeroed_and_sizes_file() {
    let p = temp_path("mem_new");
    let buf = MemoryBuffer::create(&p, 16).expect("create");
    assert_eq!(buf.len(), 16);
    assert!(buf.as_slice().iter().all(|&b| b == 0));
    // nCreate ftruncates the file to the requested length.
    assert_eq!(std::fs::metadata(&p).expect("meta").len(), 16);
    buf.release();
    cleanup(&p);
}

#[test]
fn memory_create_negative_length_is_illegal() {
    let p = temp_path("mem_neg");
    match MemoryBuffer::create(&p, -1) {
        Err(Error::Message(m)) => assert_eq!(m, "length illegal"),
        Err(e) => panic!("expected 'length illegal', got error: {e}"),
        Ok(_) => panic!("expected 'length illegal', got a buffer"),
    }
    // The check happens before open: no file may have been created.
    assert!(!p.exists());
    cleanup(&p);
}

#[test]
fn memory_create_loads_existing_same_length_file() {
    let p = temp_path("mem_load");
    std::fs::write(&p, b"hello buffer").expect("seed");
    let buf = MemoryBuffer::create(&p, 12).expect("create");
    assert_eq!(buf.as_slice(), b"hello buffer");
    buf.release();
    cleanup(&p);
}

#[test]
fn memory_create_rejects_mismatched_length() {
    let p = temp_path("mem_mismatch");
    std::fs::write(&p, b"12345").expect("seed");
    match MemoryBuffer::create(&p, 8) {
        Err(Error::Message(m)) => assert_eq!(m, "File lengths are inconsistent"),
        Err(e) => panic!("expected mismatch error, got error: {e}"),
        Ok(_) => panic!("expected mismatch error, got a buffer"),
    }
    cleanup(&p);
}

#[test]
fn memory_write_read_regions_roundtrip() {
    let p = temp_path("mem_rw");
    let mut buf = MemoryBuffer::create(&p, 16).expect("create");
    buf.write(4, b"xxABCDEFGHyy", 2, 8).expect("write");
    let mut out = [0u8; 10];
    buf.read(4, &mut out, 1, 8).expect("read");
    assert_eq!(&out, b"\0ABCDEFGH\0");
    buf.release();
    cleanup(&p);
}

#[test]
fn memory_region_out_of_bounds_is_an_error_not_a_wild_access() {
    let p = temp_path("mem_oob");
    let mut buf = MemoryBuffer::create(&p, 4).expect("create");
    assert!(buf.write(3, b"ab", 0, 2).is_err());
    let mut out = [0u8; 2];
    assert!(buf.read(3, &mut out, 0, 2).is_err());
    buf.release();
    cleanup(&p);
}

#[test]
fn memory_flush_persists_whole_buffer() {
    let p = temp_path("mem_flush");
    let mut buf = MemoryBuffer::create(&p, 8).expect("create");
    buf.write(0, b"FLUSHED!", 0, 8).expect("write");
    buf.flush().expect("flush");
    buf.release();
    assert_eq!(std::fs::read(&p).expect("read back"), b"FLUSHED!");
    cleanup(&p);
}

// ---------- MMapBuffer ----------

#[test]
fn mmap_create_on_missing_file_is_zeroed_and_sizes_file() {
    let p = temp_path("mmap_new");
    let buf = MMapBuffer::create(&p, 32).expect("create");
    assert_eq!(buf.len(), 32);
    assert!(buf.as_slice().iter().all(|&b| b == 0));
    assert_eq!(std::fs::metadata(&p).expect("meta").len(), 32);
    buf.release();
    cleanup(&p);
}

#[test]
fn mmap_create_loads_existing_file_and_rejects_mismatch() {
    let p = temp_path("mmap_load");
    std::fs::write(&p, b"mmap-data!").expect("seed");
    let buf = MMapBuffer::create(&p, 10).expect("create");
    assert_eq!(buf.as_slice(), b"mmap-data!");
    buf.release();

    match MMapBuffer::create(&p, 11) {
        Err(Error::Message(m)) => assert_eq!(m, "inconsistent file length"),
        Err(e) => panic!("expected mismatch error, got error: {e}"),
        Ok(_) => panic!("expected mismatch error, got a buffer"),
    }
    cleanup(&p);
}

#[test]
fn mmap_write_flush_persists() {
    let p = temp_path("mmap_flush");
    let mut buf = MMapBuffer::create(&p, 8).expect("create");
    buf.write(2, b"SYNCED", 0, 6).expect("write");
    buf.flush().expect("flush (msync analogue)");
    buf.release();
    assert_eq!(std::fs::read(&p).expect("read back"), b"\0\0SYNCED");
    cleanup(&p);
}

#[test]
fn mmap_remap_grows_with_zero_fill_and_shrinks() {
    let p = temp_path("mmap_remap");
    let mut buf = MMapBuffer::create(&p, 4).expect("create");
    buf.write(0, b"ABCD", 0, 4).expect("write");
    buf.remap(8).expect("remap grow");
    assert_eq!(buf.as_slice(), b"ABCD\0\0\0\0");
    buf.remap(2).expect("remap shrink");
    assert_eq!(buf.as_slice(), b"AB");
    buf.release();
    cleanup(&p);
}

#[test]
fn mmap_remap_then_flush_extends_file() {
    let p = temp_path("mmap_remap_flush");
    let mut buf = MMapBuffer::create(&p, 4).expect("create");
    buf.write(0, b"ABCD", 0, 4).expect("write");
    buf.remap(6).expect("remap");
    buf.write(4, b"EF", 0, 2).expect("write grown region");
    buf.flush().expect("flush");
    buf.release();
    assert_eq!(std::fs::read(&p).expect("read back"), b"ABCDEF");
    cleanup(&p);
}
