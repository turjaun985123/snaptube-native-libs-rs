//! A [`NativeBackend`] implementing the `meta()` opcodes whose bodies
//! were recovered in the 2026-12-02 REA/Ghidra follow-up audit
//! (workstream 5). Evidence summary — see `README.md` ("Recovered
//! per-opcode bodies") for the full trail:
//!
//! * The `meta()` entry stub (ELF `0x3A0BC`) RC4-decrypts the token
//!   `"38816"` (cipher @ `0x1008F`, key @ `0x10094`, via the RC4 core
//!   at ELF `0x1C3F8`) and enters the flattened body at
//!   `0x3A749 − (38816 >> 5)` = ELF `0x3A28C`.
//! * That body (`FUN_0013a28c`) is a classic flattened state machine:
//!   its states test the opcode word of the args struct
//!   (`{env, code, ctx, arg}`) and, per opcode, convert the argument
//!   with a JNI helper and store the result into a distinct global
//!   slot, or produce a return object. The return slot is zeroed on
//!   entry, so every opcode not listed as returning a value below
//!   returns `null` — modelled here as `None`.
//! * Argument converters, all decompiled: `FUN_00117998` =
//!   Java `String` → heap C string (via `getBytes("utf-8")`);
//!   `FUN_00116354` = `strtoll(s, NULL, 10)`; `FUN_0011826c` =
//!   `Integer.intValue()`; `FUN_0011860c` = `Boolean.booleanValue()`
//!   written to a caller-supplied flag byte; `FUN_001162c0` = `strdup`.
//!
//! Only opcodes whose *complete* native path is evidence-backed and
//! portable are implemented. Opcodes that depend on the Android
//! runtime (system properties, `Context`, package manager) or on a
//! still-unrecovered sub-parser (`223`, `224`, `302`, …) keep
//! returning `None` here and are documented in the README — their
//! behaviour is **not** invented.

use std::path::PathBuf;

use crate::codes;
use crate::{MetaValue, NativeBackend};

/// Path the native boot-id reader opens (RC4/XOR-decrypted string in
/// `FUN_0011dfb8`, ELF `0x1DFB8`): it reads up to 36 bytes into a
/// zeroed 37-byte buffer and returns it as the boot id string.
pub const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// Default string stored by opcode `171` when its argument cannot be
/// converted to a C string (XOR-decrypted literal `"!error!"` in
/// `FUN_00124efc`, ELF `0x124EFC`).
const ERROR_LITERAL: &str = "!error!";

/// `strtoll(s, NULL, 10)` semantics, as in the statically linked
/// `FUN_00116124`: skip leading whitespace, optional sign, decimal
/// digits; no digits → 0; overflow clamps to `i64::MAX` / `i64::MIN`.
fn strtoll10(s: &str) -> i64 {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'-' || b[i] == b'+') {
        neg = b[i] == b'-';
        i += 1;
    }
    let mut acc: i64 = 0;
    let mut any = false;
    while i < b.len() && b[i].is_ascii_digit() {
        any = true;
        let d = (b[i] - b'0') as i64;
        acc = if neg {
            acc.checked_mul(10)
                .and_then(|v| v.checked_sub(d))
                .unwrap_or(i64::MIN)
        } else {
            acc.checked_mul(10)
                .and_then(|v| v.checked_add(d))
                .unwrap_or(i64::MAX)
        };
        i += 1;
    }
    if any {
        acc
    } else {
        0
    }
}

fn str_arg(arg: Option<&MetaValue>) -> Option<&str> {
    match arg {
        Some(MetaValue::Str(s)) => Some(s),
        _ => None,
    }
}

/// Stateful model of the recovered `meta()` global slots.
///
/// Each field corresponds to one native global written by exactly one
/// opcode (ELF address in the accessor docs). All slots start in
/// their power-on state (zero / empty / `false`), as in the `.bss`
/// of the original library.
#[derive(Debug, Clone)]
pub struct RecoveredBackend {
    /// Opcode 101 → global `0x510E8`: `strtoll(arg)`.
    long_101: i64,
    /// Opcode 105 → global `0x510EC`: `strtoll(arg)`.
    long_105: i64,
    /// Opcode 102 → global `0x523A0`: C-string arg (stored as-is).
    str_102: Option<String>,
    /// Opcode 103 → global `0x523C8`: C-string arg (old value freed).
    str_103: Option<String>,
    /// Opcode 104 → global `0x523D8`: C-string arg.
    str_104: Option<String>,
    /// Opcode 106 → global behind pointer slot `0x4C588`: C-string arg.
    str_106: Option<String>,
    /// Opcode 107 → global behind pointer slot `0x4C598`: C-string arg.
    str_107: Option<String>,
    /// Opcode 108 → global behind pointer slot `0x4C5A0`: C-string arg.
    str_108: Option<String>,
    /// Opcode 109 → global behind pointer slot `0x4C590`: C-string arg.
    str_109: Option<String>,
    /// Opcode 111 → global `0x523D0`: C-string arg (old value freed).
    str_111: Option<String>,
    /// Opcode 114 → global `0x523A8`: `Integer.intValue()` of arg.
    int_114: i32,
    /// Opcode 115 → global `0x523B0`: C-string arg (old value freed).
    str_115: Option<String>,
    /// Opcode 152 → global `0x523B8`: `strdup` of C-string arg.
    str_152: Option<String>,
    /// Opcode 153 → global `0x523C0`: `strdup` of C-string arg.
    str_153: Option<String>,
    /// Opcode 159 → global `0x52480`: C-string arg (old value freed).
    str_159: Option<String>,
    /// Opcode 165 → flag byte `0x52488`: `Boolean.booleanValue()`.
    flag_165: bool,
    /// Opcode 166 → flag byte `0x5248C`: `Boolean.booleanValue()`.
    flag_166: bool,
    /// Opcode 167 → flag byte `0x52490`: `Boolean.booleanValue()`.
    flag_167: bool,
    /// Opcode 171 → global `0x522B0`: last stored C-string arg.
    store_171: Option<String>,
    /// Opcode 171 → counter `0x50F6C` (reset to 0 at 999999, then
    /// incremented once per call).
    count_171: i32,
    /// Opcode 171 → counter `0x50F68` (incremented once per call
    /// whose argument converted successfully).
    count_171_args: i32,
    /// Opcode 303's token cache (`0x522C8`, a 256-byte buffer in the
    /// original). Written natively only by opcode 302's unrecovered
    /// parser and by the on-disk cache loader `FUN_00129cdc`;
    /// see [`RecoveredBackend::load_token_cache`].
    token_cache: Option<String>,
    /// Source path for opcode 172; defaults to [`BOOT_ID_PATH`].
    /// (A test seam — the native path is fixed.)
    boot_id_path: PathBuf,
}

impl Default for RecoveredBackend {
    fn default() -> Self {
        RecoveredBackend {
            long_101: 0,
            long_105: 0,
            str_102: None,
            str_103: None,
            str_104: None,
            str_106: None,
            str_107: None,
            str_108: None,
            str_109: None,
            str_111: None,
            int_114: 0,
            str_115: None,
            str_152: None,
            str_153: None,
            str_159: None,
            flag_165: false,
            flag_166: false,
            flag_167: false,
            store_171: None,
            count_171: 0,
            count_171_args: 0,
            token_cache: None,
            boot_id_path: PathBuf::from(BOOT_ID_PATH),
        }
    }
}

impl RecoveredBackend {
    /// A fresh backend with all native globals in their initial state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Opcode 101's stored value (global `0x510E8`).
    pub fn long_101(&self) -> i64 {
        self.long_101
    }
    /// Opcode 105's stored value (global `0x510EC`).
    pub fn long_105(&self) -> i64 {
        self.long_105
    }
    /// Opcode 102's stored string (global `0x523A0`).
    pub fn str_102(&self) -> Option<&str> {
        self.str_102.as_deref()
    }
    /// Opcode 103's stored string (global `0x523C8`).
    pub fn str_103(&self) -> Option<&str> {
        self.str_103.as_deref()
    }
    /// Opcode 104's stored string (global `0x523D8`).
    pub fn str_104(&self) -> Option<&str> {
        self.str_104.as_deref()
    }
    /// Opcode 106's stored string (pointer slot `0x4C588`).
    pub fn str_106(&self) -> Option<&str> {
        self.str_106.as_deref()
    }
    /// Opcode 107's stored string (pointer slot `0x4C598`).
    pub fn str_107(&self) -> Option<&str> {
        self.str_107.as_deref()
    }
    /// Opcode 108's stored string (pointer slot `0x4C5A0`).
    pub fn str_108(&self) -> Option<&str> {
        self.str_108.as_deref()
    }
    /// Opcode 109's stored string (pointer slot `0x4C590`).
    pub fn str_109(&self) -> Option<&str> {
        self.str_109.as_deref()
    }
    /// Opcode 111's stored string (global `0x523D0`).
    pub fn str_111(&self) -> Option<&str> {
        self.str_111.as_deref()
    }
    /// Opcode 114's stored value (global `0x523A8`).
    pub fn int_114(&self) -> i32 {
        self.int_114
    }
    /// Opcode 115's stored string (global `0x523B0`).
    pub fn str_115(&self) -> Option<&str> {
        self.str_115.as_deref()
    }
    /// Opcode 152's stored string (global `0x523B8`).
    pub fn str_152(&self) -> Option<&str> {
        self.str_152.as_deref()
    }
    /// Opcode 153's stored string (global `0x523C0`).
    pub fn str_153(&self) -> Option<&str> {
        self.str_153.as_deref()
    }
    /// Opcode 159's stored string (global `0x52480`).
    pub fn str_159(&self) -> Option<&str> {
        self.str_159.as_deref()
    }
    /// Opcode 165's stored flag (byte `0x52488`).
    pub fn flag_165(&self) -> bool {
        self.flag_165
    }
    /// Opcode 166's stored flag (byte `0x5248C`).
    pub fn flag_166(&self) -> bool {
        self.flag_166
    }
    /// Opcode 167's stored flag (byte `0x52490`).
    pub fn flag_167(&self) -> bool {
        self.flag_167
    }
    /// Opcode 171's last stored string (global `0x522B0`).
    pub fn store_171(&self) -> Option<&str> {
        self.store_171.as_deref()
    }
    /// Opcode 171's call counter (global `0x50F6C`).
    pub fn count_171(&self) -> i32 {
        self.count_171
    }
    /// Opcode 171's converted-argument counter (global `0x50F68`).
    pub fn count_171_args(&self) -> i32 {
        self.count_171_args
    }
    /// The token cache read by opcode 303 (buffer `0x522C8`).
    pub fn token_cache(&self) -> Option<&str> {
        self.token_cache.as_deref()
    }

    /// Model of the native on-disk token-cache load (`FUN_00129cdc`,
    /// invoked by opcode 303 when the in-memory cache is empty):
    /// supply the cached token the original would have read from its
    /// cache file (`%s/%s` + `.804c9a5b09dc1e99aefe17dd530290c3`).
    /// The file format/location are Android-`Context`-bound and are
    /// not themselves ported.
    pub fn load_token_cache(&mut self, token: Option<String>) {
        self.token_cache = token;
    }

    /// Override the boot-id source path (test seam; the native
    /// reader's path is the fixed [`BOOT_ID_PATH`]).
    pub fn set_boot_id_path(&mut self, path: impl Into<PathBuf>) {
        self.boot_id_path = path.into();
    }

    /// Opcode 172 (`FUN_0011dfb8`): read up to 36 bytes of the
    /// boot-id file into a zeroed buffer; empty/unreadable → `None`.
    fn read_boot_id(&self) -> Option<MetaValue> {
        let data = std::fs::read(&self.boot_id_path).ok()?;
        if data.is_empty() {
            return None;
        }
        let n = data.len().min(36);
        Some(MetaValue::Str(
            String::from_utf8_lossy(&data[..n]).into_owned(),
        ))
    }
}

impl NativeBackend for RecoveredBackend {
    fn meta(&mut self, code: i32, arg: Option<&MetaValue>) -> Option<MetaValue> {
        match code {
            // strtoll setters: 101 → 0x510E8, 105 → 0x510EC.
            codes::INIT_101 => {
                if let Some(s) = str_arg(arg) {
                    self.long_101 = strtoll10(s);
                }
                None
            }
            codes::INIT_105 => {
                if let Some(s) = str_arg(arg) {
                    self.long_105 = strtoll10(s);
                }
                None
            }
            // C-string setters (conversion failure = no store).
            codes::INIT_102 => {
                if let Some(s) = str_arg(arg) {
                    self.str_102 = Some(s.to_string());
                }
                None
            }
            codes::SET_103 => {
                if let Some(s) = str_arg(arg) {
                    self.str_103 = Some(s.to_string());
                }
                None
            }
            codes::SET_104 => {
                if let Some(s) = str_arg(arg) {
                    self.str_104 = Some(s.to_string());
                }
                None
            }
            codes::INIT_106 => {
                if let Some(s) = str_arg(arg) {
                    self.str_106 = Some(s.to_string());
                }
                None
            }
            codes::INIT_107 => {
                if let Some(s) = str_arg(arg) {
                    self.str_107 = Some(s.to_string());
                }
                None
            }
            codes::INIT_108 => {
                if let Some(s) = str_arg(arg) {
                    self.str_108 = Some(s.to_string());
                }
                None
            }
            codes::INIT_109 => {
                if let Some(s) = str_arg(arg) {
                    self.str_109 = Some(s.to_string());
                }
                None
            }
            codes::SET_111 => {
                if let Some(s) = str_arg(arg) {
                    self.str_111 = Some(s.to_string());
                }
                None
            }
            codes::INIT_115 => {
                if let Some(s) = str_arg(arg) {
                    self.str_115 = Some(s.to_string());
                }
                None
            }
            codes::INIT_152 => {
                if let Some(s) = str_arg(arg) {
                    self.str_152 = Some(s.to_string());
                }
                None
            }
            codes::INIT_153 => {
                if let Some(s) = str_arg(arg) {
                    self.str_153 = Some(s.to_string());
                }
                None
            }
            codes::META_159_MCC => {
                if let Some(s) = str_arg(arg) {
                    self.str_159 = Some(s.to_string());
                }
                None
            }
            // Integer setter: 114 → 0x523A8.
            codes::INIT_114 => {
                if let Some(MetaValue::Int(v)) = arg {
                    self.int_114 = *v;
                }
                None
            }
            // Boolean flag setters: 165/166/167 → 0x52488/8C/90.
            codes::META_165_BOOT => {
                if let Some(MetaValue::Bool(v)) = arg {
                    self.flag_165 = *v;
                }
                None
            }
            codes::META_166_MNC => {
                if let Some(MetaValue::Bool(v)) = arg {
                    self.flag_166 = *v;
                }
                None
            }
            codes::META_167_MCC => {
                if let Some(MetaValue::Bool(v)) = arg {
                    self.flag_167 = *v;
                }
                None
            }
            // 171 (FUN_00124efc): bump counters; store converted arg.
            codes::META_171 => {
                if self.count_171 == 999_999 {
                    self.count_171 = 0;
                    self.count_171_args = 0;
                }
                self.count_171 += 1;
                if arg.is_some() {
                    match str_arg(arg) {
                        Some(s) => {
                            self.count_171_args += 1;
                            self.store_171 = Some(s.to_string());
                        }
                        None => {
                            self.store_171 = Some(ERROR_LITERAL.to_string());
                        }
                    }
                }
                None
            }
            // 172: boot id (FUN_0011dfb8 + NewString).
            codes::BOOT_ID => self.read_boot_id(),
            // 303 (FUN_00128fa8): the cached token string, or null
            // when the cache is empty and the on-disk load fails.
            codes::META_303 => self.token_cache.clone().map(MetaValue::Str),
            // Everything else: either not dispatched natively
            // (110, …) or not evidence-backed/portable (154–158,
            // 160, 162, 200, 222–224, 227, 301, 302, 601, …) —
            // returns null, as documented in the README.
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> MetaValue {
        MetaValue::Str(v.to_string())
    }

    #[test]
    fn strtoll_setters_101_and_105() {
        let mut b = RecoveredBackend::new();
        assert_eq!(b.meta(codes::INIT_101, Some(&s("1"))), None);
        assert_eq!(b.long_101(), 1);
        assert_eq!(b.meta(codes::INIT_105, Some(&s("  -42xyz"))), None);
        assert_eq!(b.long_105(), -42);
        // Non-string arg: conversion yields no pointer, no store.
        b.meta(codes::INIT_101, Some(&MetaValue::Int(9)));
        assert_eq!(b.long_101(), 1);
        // No digits → strtoll's 0.
        b.meta(codes::INIT_101, Some(&s("abc")));
        assert_eq!(b.long_101(), 0);
    }

    #[test]
    fn string_setters_store_into_distinct_slots() {
        let mut b = RecoveredBackend::new();
        b.meta(codes::INIT_102, Some(&s("a")));
        b.meta(codes::SET_103, Some(&s("b")));
        b.meta(codes::SET_104, Some(&s("c")));
        b.meta(codes::SET_111, Some(&s("d")));
        b.meta(codes::META_159_MCC, Some(&s("310")));
        assert_eq!(b.str_102(), Some("a"));
        assert_eq!(b.str_103(), Some("b"));
        assert_eq!(b.str_104(), Some("c"));
        assert_eq!(b.str_111(), Some("d"));
        assert_eq!(b.str_159(), Some("310"));
        // Overwrite replaces (the native side frees the old value).
        b.meta(codes::SET_103, Some(&s("b2")));
        assert_eq!(b.str_103(), Some("b2"));
        // Null / wrong-typed arg stores nothing.
        b.meta(codes::SET_103, None);
        assert_eq!(b.str_103(), Some("b2"));
    }

    #[test]
    fn int_and_bool_setters() {
        let mut b = RecoveredBackend::new();
        b.meta(codes::INIT_114, Some(&MetaValue::Int(7)));
        assert_eq!(b.int_114(), 7);
        b.meta(codes::META_165_BOOT, Some(&MetaValue::Bool(true)));
        b.meta(codes::META_166_MNC, Some(&MetaValue::Bool(false)));
        b.meta(codes::META_167_MCC, Some(&MetaValue::Bool(true)));
        assert!(b.flag_165());
        assert!(!b.flag_166());
        assert!(b.flag_167());
    }

    #[test]
    fn opcode_171_counter_and_store() {
        let mut b = RecoveredBackend::new();
        b.meta(codes::META_171, None);
        assert_eq!(b.count_171(), 1);
        assert_eq!(b.count_171_args(), 0);
        assert_eq!(b.store_171(), None);
        b.meta(codes::META_171, Some(&s("scene")));
        assert_eq!(b.count_171(), 2);
        assert_eq!(b.count_171_args(), 1);
        assert_eq!(b.store_171(), Some("scene"));
        // Unconvertible arg stores the "!error!" literal.
        b.meta(codes::META_171, Some(&MetaValue::Int(3)));
        assert_eq!(b.store_171(), Some("!error!"));
        assert_eq!(b.count_171_args(), 1);
    }

    #[test]
    fn opcode_303_reads_token_cache() {
        let mut b = RecoveredBackend::new();
        assert_eq!(b.meta(codes::META_303, None), None);
        b.load_token_cache(Some("tok-9".to_string()));
        assert_eq!(
            b.meta(codes::META_303, None),
            Some(MetaValue::Str("tok-9".to_string()))
        );
    }

    #[test]
    fn opcode_172_boot_id_shape() {
        // Where the host exposes the real boot_id file (Linux CI),
        // the result is its first 36 bytes; elsewhere it is None.
        // Either way the call must not panic and any string returned
        // is at most 36 bytes, matching the native 0x24-byte read.
        let mut b = RecoveredBackend::new();
        if let Some(MetaValue::Str(v)) = b.meta(codes::BOOT_ID, None) {
            assert!(v.len() <= 36);
            assert!(!v.is_empty());
        }
    }

    #[test]
    fn unrecovered_opcodes_stay_null() {
        let mut b = RecoveredBackend::new();
        for code in [
            codes::FEATURE_HASH,
            codes::META_223,
            codes::META_302,
            codes::META_158,
            codes::META_160,
            110,
            999,
        ] {
            assert_eq!(b.meta(code, Some(&s("x"))), None, "code {code}");
        }
    }
}
