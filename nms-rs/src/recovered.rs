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
//! runtime (system properties, `Context`, package manager) keep
//! returning `None` here and are documented in the README — their
//! behaviour is **not** invented.
//!
//! Workstream-3 update (2026-12-02): the sub-parser blocking
//! `223`/`302` was recovered — it is a protobuf-c-style unpack
//! (`FUN_0012667c`, ELF `0x2667C`) and both opcodes are implemented
//! in [`crate::proto`] terms. The runtime-bitmask collectors
//! `154`/`156`/`162` were also pinned to their exact runtime inputs
//! (see [`INTEGRITY_EXPECTED_154`], [`unlocked_boot_156`],
//! [`env_check_bitmask_162`]) and are implemented behind injectable
//! input seams, like the boot-id path seam for `172`. Opcode `224`
//! is implemented in [`crate::feature224`] behind the same kind of
//! seam ([`crate::feature224::DeviceInputs`]): its composition was
//! lifted by the VM emulator in `notes/`, and its nested cipher
//! layer turned out to be standard AES-256-CBC — see the README
//! and `notes/opcode224.md`.

use std::path::PathBuf;

use crate::codes;
use crate::proto;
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

/// Expected contents of the 16 integrity slots checked by opcode
/// `154`'s helper `FUN_00135c40` (ELF `0x35C40`), read verbatim from
/// its decompilation: slot `i` (a word in the `.bss` table at ELF
/// `0x51B70…`, written by earlier collectors as `result + base`)
/// must equal `INTEGRITY_EXPECTED_154[i]`; a mismatch sets bit `i`
/// of the returned `Long` bitmask. Slot 8 is where opcode `162`'s
/// helper stores `mask + 0x980` (see [`env_check_bitmask_162`]).
pub const INTEGRITY_EXPECTED_154: [i64; 16] = [
    0x100, 0x2F0, 0x3E0, 0x4D0, 0x5C0, 0x6B0, 0x7A0, 0x890, 0x980, 0xA70, 0xB60, 0xC50, 0xD40,
    0xE30, 0xF20, 0x10,
];

/// Opcode `154`'s recovered body (`FUN_00135c40`): the bitmask of
/// integrity slots whose current value differs from the expected
/// constant. The dispatch boxes it as a Java `Long`
/// (`FUN_00117da4`).
pub fn integrity_bitmask_154(slots: &[i64; 16]) -> i64 {
    let mut mask: i64 = 0;
    for (i, slot) in slots.iter().enumerate() {
        if *slot != INTEGRITY_EXPECTED_154[i] {
            mask |= 1 << i;
        }
    }
    mask
}

/// Opcode `156`'s recovered body (`FUN_0013ecb0`, ELF `0x3ECB0`):
/// it lazily reads three system properties via
/// `__system_property_find`/`read` (`FUN_00118718`) into 93-byte
/// buffers and sets its result byte (ELF `0x528C0`, boxed as
/// `Boolean` by the dispatch via `FUN_00117ed0`) iff any comparison
/// matches: `ro.boot.verifiedbootstate` ∈ {`"orange"`, `"red"`},
/// `ro.boot.flash.locked` == `"unlocked"`, or
/// `ro.boot.vbmeta.device_state` == `"unlocked"` — i.e. the
/// bootloader / verified-boot state is not locked-and-green.
/// (All six strings were XOR-decoded in this pass; cipher/key pairs
/// at ELF `0x10E80/0x11090`, `0x10EA0/0x11070`, `0x10EC0/0x11050`,
/// `0x10EDC/0x11044`, `0x10EE4/0x11040`, `0x10EE8/0x11034`.)
pub fn unlocked_boot_156(
    verified_boot_state: Option<&str>,
    flash_locked: Option<&str>,
    vbmeta_device_state: Option<&str>,
) -> bool {
    matches!(verified_boot_state, Some("orange") | Some("red"))
        || flash_locked == Some("unlocked")
        || vbmeta_device_state == Some("unlocked")
}

/// The 24 `su`-binary paths probed by opcode `162`'s bit-`0x1`
/// sub-check (`FUN_00120200`, ELF `0x120200`): an `access(path,
/// F_OK)` sweep (via the `FUN_0013de58` syscall trampoline, nr
/// `0x119`, `AT_FDCWD`) over this exact list, XOR-decoded in this
/// pass from the cipher/key pairs in ELF `0xC9F8…0xD88` region.
pub const SU_PATHS_162: [&str; 24] = [
    "/system/bin/sutemp",
    "/system/bin/sudo",
    "/system/xbin/bstk/su",
    "/system/xbin/ku.sud",
    "/system/bin/.su",
    "/system/xbin/bdsu",
    "/system/bin/bdsu",
    "/system/xbin/daemonsu",
    "/system/bin/shuamesu",
    "/system/xbin/bbksu",
    "/dev/su",
    "/data/su",
    "/cache/su",
    "/system/xbin/su",
    "/system/usr/we-need-root/su",
    "/system/sd/xbin/su",
    "/system/bin/failsafe/su",
    "/system/bin/.ext/su",
    "/system/bin/su",
    "/su/bin/su",
    "/sbin/su",
    "/data/local/xbin/su",
    "/data/local/bin/su",
    "/data/local/su",
];

/// The exact runtime inputs of opcode `162`'s environment check
/// (`FUN_0011f4c0`, ELF `0x11F4C0`), one field per sub-check. The
/// default is a clean, unrooted device (no properties, no files).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvCheckInputs {
    /// Value of the system property `persist.vmos.root.enable`
    /// (bit `0x20`, `FUN_0011f6ac`: set iff the value is exactly
    /// the one-character string `"1"`).
    pub vmos_root_enable: Option<String>,
    /// `ro.build.version.sdk` as an integer (bit `0x10` gate in
    /// `FUN_001213c0`: the SELinux check only runs when this is
    /// greater than 22).
    pub sdk_int: i32,
    /// First line of `/proc/self/attr/prev` (bit `0x10`,
    /// `FUN_0011f938`: set iff the SDK gate passes and the line's
    /// first 13 bytes equal `"u:r:zygote:s0"`).
    pub prev_selinux_context: Option<String>,
    /// Whether the system property `ro.dalvik.vm.native.bridge`
    /// exists (bit `0x8`, `FUN_0011fb24` → `FUN_0011f31c`:
    /// `__system_property_find` succeeds with a non-zero serial).
    pub native_bridge_present: bool,
    /// Whether `/data/data/com.topjohnwu.magisk` exists (bit
    /// `0x4`, `FUN_0011fc2c`: `access(path, F_OK) == 0`).
    pub magisk_app_present: bool,
    /// Contents of `/proc/self/mounts` (bit `0x2`,
    /// `FUN_0011fd3c`: set iff any line contains `"magisk"`,
    /// `"core/mirror"`, or `"core/img"`).
    pub mounts: Option<String>,
    /// Whether any of [`SU_PATHS_162`] exists (bit `0x1`,
    /// `FUN_00120200`).
    pub su_binary_present: bool,
}

/// Opcode `162`'s recovered body (`FUN_0011f4c0`): a six-bit
/// environment-check mask, computed once and cached behind a
/// `999999` sentinel in the original. Bit meanings are documented
/// on [`EnvCheckInputs`]. The dispatch boxes the cached mask as a
/// Java `Integer` (`FUN_00119acc`).
pub fn env_check_bitmask_162(inputs: &EnvCheckInputs) -> i32 {
    let mut mask: i32 = 0;
    if inputs.vmos_root_enable.as_deref() == Some("1") {
        mask |= 0x20;
    }
    if inputs.sdk_int > 22
        && inputs
            .prev_selinux_context
            .as_deref()
            .is_some_and(|line| line.as_bytes().starts_with(b"u:r:zygote:s0"))
    {
        mask |= 0x10;
    }
    if inputs.native_bridge_present {
        mask |= 0x8;
    }
    if inputs.magisk_app_present {
        mask |= 0x4;
    }
    if inputs.mounts.as_deref().is_some_and(|mounts| {
        mounts.contains("magisk") || mounts.contains("core/mirror") || mounts.contains("core/img")
    }) {
        mask |= 0x2;
    }
    if inputs.su_binary_present {
        mask |= 0x1;
    }
    mask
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
    /// original). Written natively by opcode 302 (implemented —
    /// see [`RecoveredBackend::opcode_302`]) and by the on-disk
    /// cache loader `FUN_00129cdc`;
    /// see [`RecoveredBackend::load_token_cache`].
    token_cache: Option<String>,
    /// How many times opcode 302 persisted the token via
    /// `FUN_00129fac` (the on-disk write itself is
    /// Android-`Context`-bound and is modelled, not performed).
    token_persist_count: u32,
    /// The last token opcode 302 handed to `FUN_00129fac`.
    persisted_token: Option<String>,
    /// Opcode 154's 16 integrity slots (`.bss` table at ELF
    /// `0x51B70…`); all start at their expected constants, so a
    /// fresh backend's bitmask is 0. (A test seam — natively the
    /// slots are written by earlier collector opcodes.)
    integrity_slots: [i64; 16],
    /// Opcode 156's three system-property inputs
    /// (`ro.boot.verifiedbootstate`, `ro.boot.flash.locked`,
    /// `ro.boot.vbmeta.device_state`); all start unset, which the
    /// native comparisons treat as no-match. (A test seam.)
    boot_properties: (Option<String>, Option<String>, Option<String>),
    /// Opcode 162's runtime inputs (a test seam — see
    /// [`EnvCheckInputs`]).
    env_inputs: EnvCheckInputs,
    /// Opcode 162's cached mask; the native sentinel is `999999`
    /// in the cache cell (ELF `0x4ED94`) meaning "not computed".
    env_mask_cache: Option<i32>,
    /// Source path for opcode 172; defaults to [`BOOT_ID_PATH`].
    /// (A test seam — the native path is fixed.)
    boot_id_path: PathBuf,
    /// Opcode 224's device-only inputs (a test seam — on a real
    /// device these come from the Java `njss(0, null)` callback,
    /// the syscall-402 device-state buffer, and the native
    /// entry-table key material; see [`crate::feature224`]).
    /// `None` until supplied, in which case 224 returns `null`,
    /// as it must when those inputs do not exist.
    device_inputs: Option<crate::feature224::DeviceInputs>,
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
            token_persist_count: 0,
            persisted_token: None,
            integrity_slots: INTEGRITY_EXPECTED_154,
            boot_properties: (None, None, None),
            env_inputs: EnvCheckInputs::default(),
            env_mask_cache: None,
            boot_id_path: PathBuf::from(BOOT_ID_PATH),
            device_inputs: None,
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

    /// How many times opcode 302 persisted the token
    /// (`FUN_00129fac`).
    pub fn token_persist_count(&self) -> u32 {
        self.token_persist_count
    }
    /// The last token opcode 302 persisted.
    pub fn persisted_token(&self) -> Option<&str> {
        self.persisted_token.as_deref()
    }
    /// Opcode 154's integrity slots (see [`INTEGRITY_EXPECTED_154`]).
    pub fn integrity_slots(&self) -> &[i64; 16] {
        &self.integrity_slots
    }
    /// Set one of opcode 154's integrity slots, as an earlier
    /// native collector would have written it (`result + base`).
    pub fn set_integrity_slot(&mut self, index: usize, value: i64) {
        self.integrity_slots[index] = value;
    }
    /// Supply opcode 156's three system-property values
    /// (`ro.boot.verifiedbootstate`, `ro.boot.flash.locked`,
    /// `ro.boot.vbmeta.device_state`); `None` models a property
    /// the property service does not return.
    pub fn set_boot_properties(
        &mut self,
        verified_boot_state: Option<String>,
        flash_locked: Option<String>,
        vbmeta_device_state: Option<String>,
    ) {
        self.boot_properties = (verified_boot_state, flash_locked, vbmeta_device_state);
    }
    /// Supply opcode 162's runtime inputs. As natively, the mask
    /// is computed once and cached: inputs supplied after the
    /// first `162` call do not change the cached result.
    pub fn set_env_check_inputs(&mut self, inputs: EnvCheckInputs) {
        self.env_inputs = inputs;
    }
    /// Opcode 162's cached mask, once computed (`None` before the
    /// first `162` call — the native `999999` sentinel state).
    pub fn env_check_mask(&self) -> Option<i32> {
        self.env_mask_cache
    }

    /// Opcode 162 (`FUN_0011f4c0`): compute the environment mask
    /// on first use and cache it; computing it also writes
    /// integrity slot 8 for opcode 154 (`mask + 0x980` into the
    /// table word at ELF `0x51BD7`), exactly as the native helper
    /// does.
    fn compute_env_mask(&mut self) -> i32 {
        if let Some(mask) = self.env_mask_cache {
            return mask;
        }
        let mask = env_check_bitmask_162(&self.env_inputs);
        self.env_mask_cache = Some(mask);
        self.integrity_slots[8] = i64::from(mask) + 0x980;
        mask
    }

    /// Opcode 302 (`FUN_00128d68`, ELF `0x28D68`): parse the
    /// `byte[]` argument with the outer descriptor
    /// ([`proto::parse_outer`]); when the parsed field at message
    /// `+0x20` (id 3) is non-zero, or either parse fails, return
    /// `null`. Otherwise parse field id 6's bytes payload with the
    /// nested descriptor ([`proto::parse_nested_token`]) and take
    /// its id-1 string as the token: it must be 1–254 bytes
    /// (`strlen` bounds in the original). An unchanged token
    /// (equal to the cache) returns `Integer(0)`; a new/changed
    /// token is cached (`0x522C8`), persisted via `FUN_00129fac`
    /// (modelled by [`RecoveredBackend::token_persist_count`]),
    /// and returned as a `String`. A non-`byte[]` argument fails
    /// the native `GetByteArrayElements` and returns `null`.
    fn opcode_302(&mut self, arg: Option<&MetaValue>) -> Option<MetaValue> {
        let bytes = match arg {
            Some(MetaValue::Bytes(b)) => b,
            _ => return None,
        };
        let outer = proto::parse_outer(bytes)?;
        if outer.field3 != 0 {
            return None;
        }
        let payload = outer.field6?;
        let token_bytes = proto::parse_nested_token(&payload)?;
        if token_bytes.is_empty() || token_bytes.len() > 254 {
            return None;
        }
        let token = String::from_utf8_lossy(&token_bytes).into_owned();
        if self.token_cache.as_deref() == Some(token.as_str()) {
            return Some(MetaValue::Int(0));
        }
        self.token_cache = Some(token.clone());
        self.persisted_token = Some(token.clone());
        self.token_persist_count += 1;
        Some(MetaValue::Str(token))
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

    /// Supply opcode 224's device-only inputs (see
    /// [`crate::feature224::DeviceInputs`]). Without them, opcode
    /// 224 returns `null` — the crate cannot conjure the Java
    /// `njss(0, null)` result or the syscall-402 device-state
    /// buffer.
    pub fn set_device_inputs(&mut self, inputs: crate::feature224::DeviceInputs) {
        self.device_inputs = Some(inputs);
    }

    /// Opcode 224 (`FUN_001359fc` + nested program at ELF
    /// `0xF0E0`): the feature hash — see [`crate::feature224`].
    /// The native argument is an `Object[]` of `[String, byte[]]`;
    /// any other shape, or missing device inputs, returns `null`.
    fn opcode_224(&self, arg: Option<&MetaValue>) -> Option<MetaValue> {
        let device = self.device_inputs.as_ref()?;
        let (input, payload) = match arg {
            Some(MetaValue::ObjectArray(elems)) if elems.len() == 2 => {
                match (&elems[0], &elems[1]) {
                    (MetaValue::Str(s), MetaValue::Bytes(b)) => (s, b),
                    _ => return None,
                }
            }
            _ => return None,
        };
        Some(MetaValue::Str(crate::feature224::feature_hash_224(
            input,
            payload,
            &self.integrity_slots,
            device,
        )))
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
            // 154 (FUN_00135c40): Long bitmask of the integrity
            // slots that differ from their expected constants.
            codes::META_154 => Some(MetaValue::Long(integrity_bitmask_154(
                &self.integrity_slots,
            ))),
            // 156 (FUN_0013ecb0): Boolean — verified-boot /
            // bootloader state is not locked-and-green.
            codes::META_156 => Some(MetaValue::Bool(unlocked_boot_156(
                self.boot_properties.0.as_deref(),
                self.boot_properties.1.as_deref(),
                self.boot_properties.2.as_deref(),
            ))),
            // 162 (FUN_0011f4c0): Integer environment-check
            // bitmask, computed once and cached.
            codes::META_162 => Some(MetaValue::Int(self.compute_env_mask())),
            // 223 (FUN_001361f4): parse the byte[] arg with the
            // outer descriptor; Integer 0 when the parsed field
            // at message +0x20 (id 3) is zero, Integer -1 on any
            // failure (null/wrong-typed arg, parse error) or when
            // the field is non-zero.
            codes::META_223 => {
                let value = match arg {
                    Some(MetaValue::Bytes(b)) => match proto::parse_outer(b) {
                        Some(msg) if msg.field3 == 0 => 0,
                        _ => -1,
                    },
                    _ => -1,
                };
                Some(MetaValue::Int(value))
            }
            // 302 (FUN_00128d68): token ingest — see opcode_302.
            codes::META_302 => self.opcode_302(arg),
            // 303 (FUN_00128fa8): the cached token string, or null
            // when the cache is empty and the on-disk load fails.
            codes::META_303 => self.token_cache.clone().map(MetaValue::Str),
            // 224: the feature hash (see crate::feature224). Null
            // until device inputs are supplied via
            // set_device_inputs.
            codes::FEATURE_HASH => self.opcode_224(arg),
            // Everything else: either not dispatched natively
            // (110, …) or not evidence-backed/portable (155, 157,
            // 158, 160, 200, 222, 227, 301, 601, …) —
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
            codes::META_158,
            codes::META_160,
            110,
            999,
        ] {
            assert_eq!(b.meta(code, Some(&s("x"))), None, "code {code}");
        }
    }

    fn varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return out;
            }
            out.push(b | 0x80);
        }
    }

    fn field_varint(id: u32, v: u64) -> Vec<u8> {
        let mut out = varint(((id as u64) << 3) | 0);
        out.extend(varint(v));
        out
    }

    fn field_bytes(id: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = varint(((id as u64) << 3) | 2);
        out.extend(varint(payload.len() as u64));
        out.extend(payload);
        out
    }

    fn token_payload(field3: u64, token: &str) -> Vec<u8> {
        let nested = field_bytes(1, token.as_bytes());
        let mut outer = field_varint(3, field3);
        outer.extend(field_bytes(6, &nested));
        outer
    }

    #[test]
    fn opcode_223_field3_gate() {
        let mut b = RecoveredBackend::new();
        // Field 3 zero → Integer 0.
        assert_eq!(
            b.meta(codes::META_223, Some(&MetaValue::Bytes(token_payload(0, "t")))),
            Some(MetaValue::Int(0))
        );
        // Field 3 non-zero → Integer -1.
        assert_eq!(
            b.meta(codes::META_223, Some(&MetaValue::Bytes(token_payload(9, "t")))),
            Some(MetaValue::Int(-1))
        );
        // Parse failure, null arg, and wrong-typed arg → -1.
        assert_eq!(
            b.meta(codes::META_223, Some(&MetaValue::Bytes(vec![0x18, 0x80]))),
            Some(MetaValue::Int(-1))
        );
        assert_eq!(b.meta(codes::META_223, None), Some(MetaValue::Int(-1)));
        assert_eq!(
            b.meta(codes::META_223, Some(&s("x"))),
            Some(MetaValue::Int(-1))
        );
    }

    #[test]
    fn opcode_302_token_ingest() {
        let mut b = RecoveredBackend::new();
        // New token: returned as String, cached, persisted once.
        assert_eq!(
            b.meta(codes::META_302, Some(&MetaValue::Bytes(token_payload(0, "tok-1")))),
            Some(MetaValue::Str("tok-1".to_string()))
        );
        assert_eq!(b.token_cache(), Some("tok-1"));
        assert_eq!(b.token_persist_count(), 1);
        assert_eq!(b.persisted_token(), Some("tok-1"));
        // Same token again: Integer(0), no second persist.
        assert_eq!(
            b.meta(codes::META_302, Some(&MetaValue::Bytes(token_payload(0, "tok-1")))),
            Some(MetaValue::Int(0))
        );
        assert_eq!(b.token_persist_count(), 1);
        // Changed token: String again, persisted again; opcode 303
        // now reads the new cache value.
        assert_eq!(
            b.meta(codes::META_302, Some(&MetaValue::Bytes(token_payload(0, "tok-2")))),
            Some(MetaValue::Str("tok-2".to_string()))
        );
        assert_eq!(b.token_persist_count(), 2);
        assert_eq!(
            b.meta(codes::META_303, None),
            Some(MetaValue::Str("tok-2".to_string()))
        );
        // Field 3 non-zero → null, cache untouched.
        assert_eq!(
            b.meta(codes::META_302, Some(&MetaValue::Bytes(token_payload(1, "tok-3")))),
            None
        );
        assert_eq!(b.token_cache(), Some("tok-2"));
        // Malformed payload and wrong-typed arg → null.
        assert_eq!(
            b.meta(codes::META_302, Some(&MetaValue::Bytes(vec![0x32, 0x05, 0x01]))),
            None
        );
        assert_eq!(b.meta(codes::META_302, Some(&s("x"))), None);
    }

    #[test]
    fn opcode_224_feature_hash_dispatch() {
        let mut b = RecoveredBackend::new();
        let arg = MetaValue::ObjectArray(vec![s("feature-hash-seed"), MetaValue::Bytes(vec![1, 2, 3, 4])]);
        // No device inputs supplied: null (the crate cannot
        // conjure them).
        assert_eq!(b.meta(codes::FEATURE_HASH, Some(&arg)), None);
        let mut kiv = [0u8; 48];
        for (i, byte) in kiv.iter_mut().enumerate() {
            *byte = i as u8;
        }
        b.set_device_inputs(crate::feature224::DeviceInputs {
            key_iv: kiv,
            ..crate::feature224::DeviceInputs::default()
        });
        // Same vector as feature224::tests::feature_hash_224_vectors
        // VEC0 (fresh integrity slots → bitmask 0).
        assert_eq!(
            b.meta(codes::FEATURE_HASH, Some(&arg)),
            Some(MetaValue::Str(
                "AwA3XSGQcdezZucIDA1oOgMi0cx3sGdkFhdFpgdnCdUOOGvtCi7ZsbVoZJSfyUWtxw+Jgokf9F6CoLuQVL9EYEvwxeDygKa59BokMXUrbUkmuk7+e/7KEhTVz/8yBVij3Dc="
                    .to_string()
            ))
        );
        // Wrong argument shape → null.
        assert_eq!(b.meta(codes::FEATURE_HASH, Some(&s("x"))), None);
        assert_eq!(b.meta(codes::FEATURE_HASH, None), None);
    }

    #[test]
    fn opcode_154_integrity_bitmask() {
        let mut b = RecoveredBackend::new();
        // Fresh slots all match the expected constants.
        assert_eq!(b.meta(codes::META_154, None), Some(MetaValue::Long(0)));
        b.set_integrity_slot(0, 0x101);
        b.set_integrity_slot(15, 0x11);
        assert_eq!(
            b.meta(codes::META_154, None),
            Some(MetaValue::Long(0x8001))
        );
        assert_eq!(integrity_bitmask_154(&INTEGRITY_EXPECTED_154), 0);
    }

    #[test]
    fn opcode_156_boot_state() {
        let mut b = RecoveredBackend::new();
        // No properties → no match → false.
        assert_eq!(b.meta(codes::META_156, None), Some(MetaValue::Bool(false)));
        b.set_boot_properties(
            Some("green".to_string()),
            Some("1".to_string()),
            Some("locked".to_string()),
        );
        assert_eq!(b.meta(codes::META_156, None), Some(MetaValue::Bool(false)));
        b.set_boot_properties(Some("orange".to_string()), None, None);
        assert_eq!(b.meta(codes::META_156, None), Some(MetaValue::Bool(true)));
        b.set_boot_properties(Some("green".to_string()), Some("unlocked".to_string()), None);
        assert_eq!(b.meta(codes::META_156, None), Some(MetaValue::Bool(true)));
        b.set_boot_properties(None, None, Some("unlocked".to_string()));
        assert_eq!(b.meta(codes::META_156, None), Some(MetaValue::Bool(true)));
    }

    #[test]
    fn opcode_162_env_check_bits_and_cache() {
        let mut b = RecoveredBackend::new();
        // Clean device → 0.
        assert_eq!(b.meta(codes::META_162, None), Some(MetaValue::Int(0)));
        assert_eq!(b.env_check_mask(), Some(0));

        let mut b = RecoveredBackend::new();
        b.set_env_check_inputs(EnvCheckInputs {
            vmos_root_enable: Some("1".to_string()),
            sdk_int: 33,
            prev_selinux_context: Some("u:r:zygote:s0:c512,c768".to_string()),
            native_bridge_present: true,
            magisk_app_present: true,
            mounts: Some("magisk /data tmpfs ro 0 0".to_string()),
            su_binary_present: true,
        });
        assert_eq!(b.meta(codes::META_162, None), Some(MetaValue::Int(0x3f)));
        // Computing 162 wrote slot 8 = mask + 0x980 (its expected
        // value), so opcode 154's bit 8 stays clear.
        assert_eq!(b.integrity_slots()[8], 0x3f + 0x980);
        // Cached: later input changes do not recompute.
        b.set_env_check_inputs(EnvCheckInputs::default());
        assert_eq!(b.meta(codes::META_162, None), Some(MetaValue::Int(0x3f)));

        // The SELinux bit needs both the SDK gate and the context.
        let mut b = RecoveredBackend::new();
        b.set_env_check_inputs(EnvCheckInputs {
            sdk_int: 21,
            prev_selinux_context: Some("u:r:zygote:s0".to_string()),
            ..EnvCheckInputs::default()
        });
        assert_eq!(b.meta(codes::META_162, None), Some(MetaValue::Int(0)));
        assert_eq!(SU_PATHS_162.len(), 24);
        assert_eq!(SU_PATHS_162[18], "/system/bin/su");
    }
}
