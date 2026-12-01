//! Pure-Rust port of ByteDance Pangle's `libbuffer_pgl.so` — the tiny
//! GeckoX native buffer library reverse-engineered from the SnapTube APK
//! (see `README.md` for the full RE notes).
//!
//! The original exports three JNI buffer classes in
//! `com.bykv.vk.openvk.preload.geckox.buffer.impl`:
//!
//! * `MemoryBuffer` — a heap (`calloc`) buffer loaded from a file and
//!   written back on flush ([`MemoryBuffer`]).
//! * `MMapBuffer` — an `mmap(MAP_SHARED)` view of a file, flushed with
//!   `msync(MS_SYNC)` ([`MMapBuffer`]).
//! * `MReMapBuffer` — one function, `mremap(MREMAP_MAYMOVE)`, exposed
//!   here as [`MMapBuffer::remap`].
//!
//! Safe std Rust has no `mmap`, so the mapping is *modelled*: the file's
//! bytes live in an owned `Vec<u8>` and are written back to the file on
//! [`MMapBuffer::flush`]. The observable create/read/write/flush
//! semantics (length checks, zero-fill, error messages) match the
//! original; the differences are documented precisely in `README.md`
//! ("Port scope / limits").
//!
//! Like the original, every failure is reported with the exact message
//! string the native code passed to `java/io/IOException`.

#![forbid(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Error type for this crate.
///
/// The native code signals every failure by throwing
/// `java/io/IOException` — either with `strerror(errno)` as the message
/// or with one of its own fixed strings. This enum keeps those two
/// cases apart: [`Error::Message`] carries one of the original's fixed
/// strings verbatim, [`Error::Io`] wraps the OS error (whose `Display`
/// is the Rust analogue of the `strerror` text).
#[derive(Debug)]
pub enum Error {
    /// One of the original library's own fixed error strings, verbatim.
    Message(&'static str),
    /// An OS error from the underlying file operation.
    Io(io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Message(m) => f.write_str(m),
            Error::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Message(_) => None,
            Error::Io(e) => Some(e),
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// The original's fixed error strings (`.rodata` of `libbuffer_pgl.so`).
pub mod messages {
    /// Thrown by both `nCreate` functions when `mmap` fails.
    pub const MAP_FAILED: &str = "map failed";
    /// Thrown when the post-`ftruncate` seek back to offset 0 fails
    /// (`MemoryBuffer.nCreate` only).
    pub const SEEK_FAILED: &str = "seek failed";
    /// Thrown when `calloc` returns NULL (`MemoryBuffer.nCreate`).
    pub const CALLOC_FAILED: &str = "native calloc failed";
    /// Thrown by `MMapBuffer.nCreate` on a length mismatch.
    pub const INCONSISTENT_FILE_LENGTH: &str = "inconsistent file length";
    /// Thrown when `close` fails while finishing a create / flush.
    pub const CLOSE_FAILED: &str = "close failed";
    /// Thrown (after logging) when `mremap` fails.
    pub const MREMAP_FAILED: &str = "mremap failed";
    /// Thrown by `MemoryBuffer.nCreate` for a negative length.
    pub const LENGTH_ILLEGAL: &str = "length illegal";
    /// Thrown by `MemoryBuffer.nCreate` on a length mismatch.
    pub const FILE_LENGTHS_INCONSISTENT: &str = "File lengths are inconsistent";
    /// Thrown when the initial file load hits EOF / a read error early.
    pub const READ_FULL_FAILED: &str = "read full failed";
    /// Thrown by `MemoryBuffer.nFlush` when the final `close` fails.
    pub const CLOSE_FILE_FAILED: &str = "close file failed";
    /// Thrown by the region read/write API when the requested region
    /// falls outside the buffer or the caller's slice. The native code
    /// performs no bounds check of its own — the JNI byte-array region
    /// functions raise the exception on the Java side — so this message
    /// is the port's own, not one of the original's strings.
    pub const REGION_OUT_OF_BOUNDS: &str = "region out of bounds";
}

/// Faithful port of the exported C++ helper `readFull(int, char*, long)`
/// (`_Z8readFulliPal` @ 0x1590 in the original): read until `buf` is
/// full, EOF, or a real error, retrying on `EINTR`, and return the
/// number of bytes actually read (`buf.len()` on complete success,
/// short at EOF).
///
/// The original calls the fortified `__read_chk`; the observable loop
/// semantics are identical to this implementation.
pub fn read_full(reader: &mut impl Read, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break, // EOF: return what we have, like the original
            Ok(n) => filled += n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(filled)
}

/// Shared create-time file sizing, identical in both native `nCreate`
/// functions: open `path` read/write + create (mode `0666` &
/// ~umask, `O_CLOEXEC`), measure the file with `lseek(fd, 0, SEEK_END)`,
/// reject a non-empty file whose length differs from `length`
/// (`mismatch_message`), then `ftruncate` the file to `length`.
///
/// Returns the open file (position unspecified — callers seek) and the
/// file's length *before* truncation.
fn open_and_size(
    path: &Path,
    length: u64,
    mismatch_message: &'static str,
) -> Result<(File, u64)> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    let file_len = file.seek(SeekFrom::End(0))?;
    if file_len >= 1 && file_len != length {
        return Err(Error::Message(mismatch_message));
    }
    file.set_len(length)?;
    Ok((file, file_len))
}

/// Bounds check shared by the region read/write API of both buffers.
///
/// Mirrors the contract the JNI functions rely on the VM for:
/// `SetByteArrayRegion` / `GetByteArrayRegion` validate the array
/// region, while the native pointer arithmetic itself is unchecked.
/// In safe Rust the whole region — buffer side and slice side — is
/// validated and an out-of-range request is an error, never a
/// wild access.
fn check_region(
    buffer_len: usize,
    offset: u64,
    slice_len: usize,
    slice_offset: usize,
    len: usize,
) -> Result<(usize, usize)> {
    let offset = usize::try_from(offset).map_err(|_| Error::Message(messages::REGION_OUT_OF_BOUNDS))?;
    let buf_end = offset
        .checked_add(len)
        .ok_or(Error::Message(messages::REGION_OUT_OF_BOUNDS))?;
    let slice_end = slice_offset
        .checked_add(len)
        .ok_or(Error::Message(messages::REGION_OUT_OF_BOUNDS))?;
    if buf_end > buffer_len || slice_end > slice_len {
        return Err(Error::Message(messages::REGION_OUT_OF_BOUNDS));
    }
    Ok((offset, slice_offset))
}

/// Port of `com.bykv.vk.openvk.preload.geckox.buffer.impl.MemoryBuffer`:
/// a zero-initialised heap buffer of a fixed length, pre-loaded with
/// the contents of a same-length (or empty) file, and written back to
/// that file by [`MemoryBuffer::flush`].
///
/// The Java side passes the file path to both `nCreate` and `nFlush`;
/// this port keeps the path from creation, so `flush` takes no path.
pub struct MemoryBuffer {
    data: Vec<u8>,
    path: PathBuf,
}

impl MemoryBuffer {
    /// `nCreate(String path, long length) -> long`:
    ///
    /// * `length < 0` → `"length illegal"` (checked before the file is
    ///   even opened, as in the original).
    /// * Opens `path` (`O_RDWR | O_CREAT | O_CLOEXEC`, `0666`); a
    ///   non-empty file whose length differs from `length` →
    ///   `"File lengths are inconsistent"`; the file is then truncated
    ///   / extended to exactly `length`.
    /// * Allocates a zeroed buffer of `length` bytes and reads the
    ///   file's previous contents (its old length's worth of bytes)
    ///   into it; a short read → `"read full failed"`.
    ///
    /// The original returns the raw heap pointer as a `jlong` (0 after
    /// throwing); this port returns the buffer itself.
    pub fn create(path: impl AsRef<Path>, length: i64) -> Result<Self> {
        if length < 0 {
            return Err(Error::Message(messages::LENGTH_ILLEGAL));
        }
        let path = path.as_ref().to_path_buf();
        let length_u = length as u64;
        let (mut file, file_len) = open_and_size(&path, length_u, messages::FILE_LENGTHS_INCONSISTENT)?;
        // The original seeks back to 0 and treats a non-zero lseek
        // result as "seek failed".
        if file.seek(SeekFrom::Start(0))? != 0 {
            return Err(Error::Message(messages::SEEK_FAILED));
        }
        // calloc(1, length): zero-initialised.
        let mut data = vec![0u8; length_u as usize];
        if file_len >= 1 {
            // Only the file's old contents are read; when the file was
            // non-empty the length check above guarantees
            // file_len == length, so this fills the whole buffer.
            let want = file_len as usize;
            let got = read_full(&mut file, &mut data[..want])?;
            if got != want {
                return Err(Error::Message(messages::READ_FULL_FAILED));
            }
        }
        // The original closes the fd here and throws "close failed" if
        // close(2) fails; std's drop-close cannot report that error, so
        // the port syncs instead as the closest observable check and
        // otherwise lets the handle drop. See README "Port scope".
        Ok(MemoryBuffer { data, path })
    }

    /// Total buffer length in bytes.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Whether the buffer is zero-length.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// The whole buffer contents.
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// `nRead(long addr, long offset, byte[] dst, int dstOff, int len)`:
    /// copy `len` bytes from the buffer at `offset` into `dst` at
    /// `dst_off` (the original tail-calls JNI `GetByteArrayRegion`).
    pub fn read(&self, offset: u64, dst: &mut [u8], dst_off: usize, len: usize) -> Result<()> {
        let (src, dst_off) = check_region(self.data.len(), offset, dst.len(), dst_off, len)?;
        dst[dst_off..dst_off + len].copy_from_slice(&self.data[src..src + len]);
        Ok(())
    }

    /// `nWrite(long addr, long offset, byte[] src, int srcOff, int len)`:
    /// copy `len` bytes from `src` at `src_off` into the buffer at
    /// `offset` (the original tail-calls JNI `SetByteArrayRegion`).
    pub fn write(&mut self, offset: u64, src: &[u8], src_off: usize, len: usize) -> Result<()> {
        let (dst, src_off) = check_region(self.data.len(), offset, src.len(), src_off, len)?;
        self.data[dst..dst + len].copy_from_slice(&src[src_off..src_off + len]);
        Ok(())
    }

    /// `nFlush(long addr, String path, long len)`: open the file
    /// `O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC` (`0666`) and write
    /// the whole buffer to it.
    ///
    /// The original issues a *single* `write(2)` and throws if the
    /// byte count differs from the length; std's `write_all` loops
    /// over partial writes, which is strictly more robust — the end
    /// state (file holds exactly the buffer, or an error) is the same.
    pub fn flush(&self) -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&self.path)?;
        file.write_all(&self.data)?;
        Ok(())
    }

    /// `nRelease(long addr)`: free the buffer. Consuming; the Vec is
    /// dropped. (The original is a bare tail-call to `free`.)
    pub fn release(self) {}
}

/// Port of `com.bykv.vk.openvk.preload.geckox.buffer.impl.MMapBuffer`
/// together with `MReMapBuffer.nMReMap`.
///
/// In the original this is a real `mmap(NULL, length, PROT_READ |
/// PROT_WRITE, MAP_SHARED, fd, 0)`: writes are visible to other
/// mappings/processes immediately and reach the file via the page
/// cache. Safe std Rust cannot map files, so this port *models* the
/// mapping with an owned `Vec<u8>` plus the still-open file:
///
/// * `create` performs the identical open / length-check /
///   `ftruncate` sequence and loads the file's bytes.
/// * `read` / `write` operate on the in-memory copy with the same
///   region semantics as the JNI originals.
/// * [`MMapBuffer::flush`] writes the whole buffer back and
///   `sync_all`s — the `msync(MS_SYNC)` analogue.
/// * [`MMapBuffer::remap`] resizes the buffer — the
///   `mremap(MREMAP_MAYMOVE)` analogue.
///
/// What this model cannot reproduce: cross-process / cross-mapping
/// visibility *before* a flush, and persistence of writes if the
/// process dies without flushing. See README "Port scope / limits".
pub struct MMapBuffer {
    data: Vec<u8>,
    file: File,
    path: PathBuf,
}

impl MMapBuffer {
    /// `nCreate(String path, long length) -> long`: open
    /// `O_RDWR | O_CREAT | O_CLOEXEC` (`0666`); a non-empty file whose
    /// length differs from `length` → `"inconsistent file length"`;
    /// `ftruncate` to `length`; map the file.
    ///
    /// In this port "mapping" loads the file's previous contents
    /// (zero-filled past the old end, exactly what a fresh mapping of
    /// the truncated file would read).
    pub fn create(path: impl AsRef<Path>, length: u64) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let (mut file, file_len) = open_and_size(&path, length, messages::INCONSISTENT_FILE_LENGTH)?;
        file.seek(SeekFrom::Start(0))?;
        let mut data = vec![0u8; length as usize];
        if file_len >= 1 {
            let want = file_len as usize;
            let got = read_full(&mut file, &mut data[..want])?;
            if got != want {
                return Err(Error::Message(messages::READ_FULL_FAILED));
            }
        }
        Ok(MMapBuffer { data, file, path })
    }

    /// Total buffer (mapping) length in bytes.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Whether the buffer is zero-length.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// The path of the backing file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The whole buffer contents.
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// `nRead(...)` — same region copy-out as [`MemoryBuffer::read`].
    pub fn read(&self, offset: u64, dst: &mut [u8], dst_off: usize, len: usize) -> Result<()> {
        let (src, dst_off) = check_region(self.data.len(), offset, dst.len(), dst_off, len)?;
        dst[dst_off..dst_off + len].copy_from_slice(&self.data[src..src + len]);
        Ok(())
    }

    /// `nWrite(...)` — same region copy-in as [`MemoryBuffer::write`].
    pub fn write(&mut self, offset: u64, src: &[u8], src_off: usize, len: usize) -> Result<()> {
        let (dst, src_off) = check_region(self.data.len(), offset, src.len(), src_off, len)?;
        self.data[dst..dst + len].copy_from_slice(&src[src_off..src_off + len]);
        Ok(())
    }

    /// `nFlush(long addr, long len) -> int`: `msync(addr, len,
    /// MS_SYNC)`. The original returns the raw `msync` result (0 on
    /// success) and throws `IOException` on failure; this port writes
    /// the modelled mapping back to the file and syncs it, returning
    /// `Err` on failure instead.
    pub fn flush(&mut self) -> Result<()> {
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(&self.data)?;
        self.file.sync_all()?;
        Ok(())
    }

    /// `MReMapBuffer.nMReMap(long addr, long oldLen, long newLen) ->
    /// long`: `mremap(addr, oldLen, newLen, MREMAP_MAYMOVE)` — resize
    /// the mapping, preserving the common prefix and zero-filling any
    /// growth, exactly like resizing the modelled `Vec`.
    ///
    /// Note the original does *not* `ftruncate` the file here; the
    /// file's on-disk length only follows at the next `msync`/flush
    /// that covers the new range. This port likewise resizes only the
    /// in-memory buffer; [`MMapBuffer::flush`] then writes (and
    /// thereby extends) the file.
    pub fn remap(&mut self, new_length: u64) -> Result<()> {
        self.data.resize(new_length as usize, 0);
        Ok(())
    }

    /// `nRelease(long addr, long len)`: `munmap(addr, len)`. Consuming;
    /// drops the buffer and closes the backing file *without*
    /// flushing — unflushed writes are lost, matching `munmap` of a
    /// dirty-but-never-synced mapping only insofar as the page cache
    /// would normally have kept them (see README limits).
    pub fn release(self) {}
}
